package stats

import (
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

const (
	processCPUAnomalyFloor     = 5.0
	processMemoryAnomalyRatio  = 0.10
	processMemoryAnomalyFloor  = float64(16 << 20)
	processAnomalyMergeGap     = int64(30)
	processMetricRetentionDays = 90
	processRawRetentionDays    = 7
)

// ProcessMetricSample 描述一次本进程 CPU 和内存采样。
type ProcessMetricSample struct {
	SampledAt   int64
	CPUPercent  float64
	MemoryBytes int64
}

// ProcessMetricPoint 描述一个进程资源统计点。
type ProcessMetricPoint struct {
	StartedAt     int64   `json:"started_at"`
	CPUAverage    float64 `json:"cpu_average"`
	CPUMin        float64 `json:"cpu_min"`
	CPUMax        float64 `json:"cpu_max"`
	CPUMinAt      int64   `json:"cpu_min_at"`
	CPUMaxAt      int64   `json:"cpu_max_at"`
	MemoryAverage float64 `json:"memory_average"`
	MemoryMin     int64   `json:"memory_min"`
	MemoryMax     int64   `json:"memory_max"`
	MemoryMinAt   int64   `json:"memory_min_at"`
	MemoryMaxAt   int64   `json:"memory_max_at"`
}

// ProcessMetricAnomaly 描述小时归档中识别出的持续异常事件。
type ProcessMetricAnomaly struct {
	StartedAt   int64   `json:"started_at"`
	EndedAt     int64   `json:"ended_at"`
	Metric      string  `json:"metric"`
	Direction   string  `json:"direction"`
	Baseline    float64 `json:"baseline"`
	Value       float64 `json:"value"`
	ValueAt     int64   `json:"value_at"`
	SampleCount int64   `json:"sample_count"`
}

// ProcessMetricSummary 描述当前和所选范围内的进程资源概况。
type ProcessMetricSummary struct {
	CurrentCPU       float64 `json:"current_cpu"`
	CurrentMemory    int64   `json:"current_memory"`
	CurrentSampledAt int64   `json:"current_sampled_at"`
	CPUAverage       float64 `json:"cpu_average"`
	CPUMin           float64 `json:"cpu_min"`
	CPUMax           float64 `json:"cpu_max"`
	MemoryAverage    float64 `json:"memory_average"`
	MemoryMin        int64   `json:"memory_min"`
	MemoryMax        int64   `json:"memory_max"`
}

// ProcessMetrics 描述进程资源趋势和异常点查询结果。
type ProcessMetrics struct {
	From          int64                  `json:"from"`
	To            int64                  `json:"to"`
	Granularity   string                 `json:"granularity"`
	BucketSeconds int64                  `json:"bucket_seconds"`
	Points        []ProcessMetricPoint   `json:"points"`
	Anomalies     []ProcessMetricAnomaly `json:"anomalies"`
	Summary       ProcessMetricSummary   `json:"summary"`
}

type processMetricCollector interface {
	Sample(time.Time) (ProcessMetricSample, error)
}

type osProcessMetricCollector struct {
	process *process.Process
	lastAt  time.Time
	lastCPU float64
}

func newOSProcessMetricCollector() (*osProcessMetricCollector, error) {
	current, err := process.NewProcess(int32(os.Getpid()))
	if err != nil {
		return nil, fmt.Errorf("创建进程指标采集器失败: %w", err)
	}
	times, err := current.Times()
	if err != nil {
		return nil, fmt.Errorf("读取初始进程 CPU 时间失败: %w", err)
	}
	return &osProcessMetricCollector{
		process: current,
		lastAt:  time.Now(),
		lastCPU: times.User + times.System,
	}, nil
}

func (collector *osProcessMetricCollector) Sample(now time.Time) (ProcessMetricSample, error) {
	if collector == nil || collector.process == nil {
		return ProcessMetricSample{}, errors.New("进程指标采集器尚未初始化")
	}
	elapsed := now.Sub(collector.lastAt).Seconds()
	if elapsed <= 0 {
		return ProcessMetricSample{}, errors.New("进程指标采样时间间隔无效")
	}
	times, err := collector.process.Times()
	if err != nil {
		return ProcessMetricSample{}, fmt.Errorf("读取进程 CPU 时间失败: %w", err)
	}
	memory, err := collector.process.MemoryInfo()
	if err != nil {
		return ProcessMetricSample{}, fmt.Errorf("读取进程内存占用失败: %w", err)
	}
	currentCPU := times.User + times.System
	cpuPercent := (currentCPU - collector.lastCPU) / elapsed * 100
	if cpuPercent < 0 || math.IsNaN(cpuPercent) || math.IsInf(cpuPercent, 0) {
		cpuPercent = 0
	}
	collector.lastAt = now
	collector.lastCPU = currentCPU
	return ProcessMetricSample{
		SampledAt:   alignUnix(now.Unix(), int64(processSampleInterval/time.Second)),
		CPUPercent:  cpuPercent,
		MemoryBytes: int64(memory.RSS),
	}, nil
}

func (service *Service) sampleProcessMetrics(now time.Time) {
	if service == nil || service.processCollector == nil || service.db == nil {
		return
	}
	sample, err := service.processCollector.Sample(now)
	if err != nil {
		service.logger.Warn("采集进程资源指标失败", "error", err)
		return
	}
	if _, err := service.db.sqlDB.Exec(
		`INSERT INTO stat_process_15s (sampled_at, cpu_percent, memory_bytes) VALUES (?, ?, ?)
		 ON CONFLICT(sampled_at) DO UPDATE SET cpu_percent = excluded.cpu_percent, memory_bytes = excluded.memory_bytes`,
		sample.SampledAt,
		sample.CPUPercent,
		sample.MemoryBytes,
	); err != nil {
		service.logger.Error("写入进程资源采样失败", "error", err)
	}
}

func (service *Service) rollupProcessSamples(now time.Time) error {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return errors.New("统计数据库尚未初始化")
	}
	currentHour := alignUnix(now.Unix(), bucketSecondsHour)
	lastArchived := int64(service.loadMetaUint(lastProcessArchiveKey))
	queryStart := int64(0)
	if lastArchived > 0 {
		queryStart = lastArchived + bucketSecondsHour
	}
	rows, err := service.db.sqlDB.Query(
		`SELECT sampled_at, cpu_percent, memory_bytes
		 FROM stat_process_15s
		 WHERE sampled_at >= ? AND sampled_at < ?
		 ORDER BY sampled_at ASC`,
		queryStart,
		currentHour,
	)
	if err != nil {
		return fmt.Errorf("读取待归档进程资源采样失败: %w", err)
	}
	samplesByHour := make(map[int64][]ProcessMetricSample)
	for rows.Next() {
		var sample ProcessMetricSample
		if err := rows.Scan(&sample.SampledAt, &sample.CPUPercent, &sample.MemoryBytes); err != nil {
			rows.Close()
			return fmt.Errorf("读取待归档进程资源采样失败: %w", err)
		}
		hour := alignUnix(sample.SampledAt, bucketSecondsHour)
		samplesByHour[hour] = append(samplesByHour[hour], sample)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(samplesByHour) == 0 {
		return nil
	}
	hours := make([]int64, 0, len(samplesByHour))
	for hour := range samplesByHour {
		hours = append(hours, hour)
	}
	sort.Slice(hours, func(left, right int) bool { return hours[left] < hours[right] })

	transaction, err := service.db.sqlDB.Begin()
	if err != nil {
		return fmt.Errorf("开始归档进程资源事务失败: %w", err)
	}
	defer transaction.Rollback()
	latestHour := lastArchived
	for _, hour := range hours {
		point, anomalies := analyzeProcessHour(hour, samplesByHour[hour])
		if _, err := transaction.Exec(
			`INSERT INTO stat_process_hourly (
				bucket_start, cpu_avg, cpu_min, cpu_max, cpu_min_at, cpu_max_at,
				memory_avg, memory_min, memory_max, memory_min_at, memory_max_at, sample_count
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(bucket_start) DO UPDATE SET
				cpu_avg = excluded.cpu_avg, cpu_min = excluded.cpu_min, cpu_max = excluded.cpu_max,
				cpu_min_at = excluded.cpu_min_at, cpu_max_at = excluded.cpu_max_at,
				memory_avg = excluded.memory_avg, memory_min = excluded.memory_min, memory_max = excluded.memory_max,
				memory_min_at = excluded.memory_min_at, memory_max_at = excluded.memory_max_at,
				sample_count = excluded.sample_count`,
			hour,
			point.CPUAverage,
			point.CPUMin,
			point.CPUMax,
			point.CPUMinAt,
			point.CPUMaxAt,
			point.MemoryAverage,
			point.MemoryMin,
			point.MemoryMax,
			point.MemoryMinAt,
			point.MemoryMaxAt,
			len(samplesByHour[hour]),
		); err != nil {
			return fmt.Errorf("写入进程资源小时归档失败: %w", err)
		}
		if _, err := transaction.Exec(`DELETE FROM stat_process_anomaly WHERE bucket_start = ?`, hour); err != nil {
			return fmt.Errorf("清理旧进程异常事件失败: %w", err)
		}
		for _, anomaly := range anomalies {
			if _, err := transaction.Exec(
				`INSERT INTO stat_process_anomaly (
					bucket_start, started_at, ended_at, metric, direction, baseline, value, value_at, sample_count
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				hour,
				anomaly.StartedAt,
				anomaly.EndedAt,
				anomaly.Metric,
				anomaly.Direction,
				anomaly.Baseline,
				anomaly.Value,
				anomaly.ValueAt,
				anomaly.SampleCount,
			); err != nil {
				return fmt.Errorf("写入进程异常事件失败: %w", err)
			}
		}
		latestHour = hour
	}
	if latestHour > lastArchived {
		if _, err := transaction.Exec(
			`INSERT INTO stat_meta(key, value) VALUES (?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			lastProcessArchiveKey,
			fmt.Sprintf("%d", latestHour),
		); err != nil {
			return fmt.Errorf("更新进程归档进度失败: %w", err)
		}
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("提交进程资源归档事务失败: %w", err)
	}
	return nil
}

func analyzeProcessHour(bucketStart int64, samples []ProcessMetricSample) (ProcessMetricPoint, []ProcessMetricAnomaly) {
	sort.Slice(samples, func(left, right int) bool { return samples[left].SampledAt < samples[right].SampledAt })
	point := aggregateProcessSamples(bucketStart, samples)
	if len(samples) == 0 {
		return point, nil
	}
	cpuValues := make([]float64, 0, len(samples))
	memoryValues := make([]float64, 0, len(samples))
	for _, sample := range samples {
		cpuValues = append(cpuValues, sample.CPUPercent)
		memoryValues = append(memoryValues, float64(sample.MemoryBytes))
	}
	cpuBaseline, cpuMAD := medianAndMAD(cpuValues)
	memoryBaseline, memoryMAD := medianAndMAD(memoryValues)
	cpuThreshold := math.Max(3*cpuMAD, processCPUAnomalyFloor)
	memoryThreshold := math.Max(
		math.Max(3*memoryMAD, memoryBaseline*processMemoryAnomalyRatio),
		processMemoryAnomalyFloor,
	)
	anomalies := make([]ProcessMetricAnomaly, 0)
	anomalies = append(anomalies, collectProcessAnomalies(
		samples,
		"cpu",
		cpuBaseline,
		cpuThreshold,
		func(sample ProcessMetricSample) float64 { return sample.CPUPercent },
	)...)
	anomalies = append(anomalies, collectProcessAnomalies(
		samples,
		"memory",
		memoryBaseline,
		memoryThreshold,
		func(sample ProcessMetricSample) float64 { return float64(sample.MemoryBytes) },
	)...)
	sort.Slice(anomalies, func(left, right int) bool {
		if anomalies[left].StartedAt != anomalies[right].StartedAt {
			return anomalies[left].StartedAt < anomalies[right].StartedAt
		}
		if anomalies[left].Metric != anomalies[right].Metric {
			return anomalies[left].Metric < anomalies[right].Metric
		}
		return anomalies[left].Direction < anomalies[right].Direction
	})
	return point, anomalies
}

func collectProcessAnomalies(
	samples []ProcessMetricSample,
	metric string,
	baseline float64,
	threshold float64,
	valueOf func(ProcessMetricSample) float64,
) []ProcessMetricAnomaly {
	anomalies := make([]ProcessMetricAnomaly, 0)
	var active *ProcessMetricAnomaly
	var activeLastAt int64
	flush := func() {
		if active == nil {
			return
		}
		active.EndedAt = activeLastAt + int64(processSampleInterval/time.Second)
		anomalies = append(anomalies, *active)
		active = nil
	}
	for _, sample := range samples {
		value := valueOf(sample)
		direction := ""
		if value >= baseline+threshold {
			direction = "high"
		} else if value <= baseline-threshold {
			direction = "low"
		}
		if direction == "" {
			flush()
			continue
		}
		if active != nil &&
			active.Direction == direction &&
			sample.SampledAt-activeLastAt <= processAnomalyMergeGap {
			active.EndedAt = sample.SampledAt + int64(processSampleInterval/time.Second)
			active.SampleCount++
			if direction == "high" && value > active.Value ||
				direction == "low" && value < active.Value {
				active.Value = value
				active.ValueAt = sample.SampledAt
			}
			activeLastAt = sample.SampledAt
			continue
		}
		flush()
		active = &ProcessMetricAnomaly{
			StartedAt:   sample.SampledAt,
			EndedAt:     sample.SampledAt + int64(processSampleInterval/time.Second),
			Metric:      metric,
			Direction:   direction,
			Baseline:    baseline,
			Value:       value,
			ValueAt:     sample.SampledAt,
			SampleCount: 1,
		}
		activeLastAt = sample.SampledAt
	}
	flush()
	return anomalies
}

func aggregateProcessSamples(startedAt int64, samples []ProcessMetricSample) ProcessMetricPoint {
	point := ProcessMetricPoint{StartedAt: startedAt}
	if len(samples) == 0 {
		return point
	}
	point.CPUMin = math.Inf(1)
	point.CPUMinAt = samples[0].SampledAt
	point.CPUMaxAt = samples[0].SampledAt
	point.MemoryMin = math.MaxInt64
	point.MemoryMinAt = samples[0].SampledAt
	point.MemoryMaxAt = samples[0].SampledAt
	var cpuSum, memorySum float64
	for _, sample := range samples {
		cpuSum += sample.CPUPercent
		memorySum += float64(sample.MemoryBytes)
		if sample.CPUPercent < point.CPUMin {
			point.CPUMin = sample.CPUPercent
			point.CPUMinAt = sample.SampledAt
		}
		if sample.CPUPercent > point.CPUMax {
			point.CPUMax = sample.CPUPercent
			point.CPUMaxAt = sample.SampledAt
		}
		if sample.MemoryBytes < point.MemoryMin {
			point.MemoryMin = sample.MemoryBytes
			point.MemoryMinAt = sample.SampledAt
		}
		if sample.MemoryBytes > point.MemoryMax {
			point.MemoryMax = sample.MemoryBytes
			point.MemoryMaxAt = sample.SampledAt
		}
	}
	point.CPUAverage = cpuSum / float64(len(samples))
	point.MemoryAverage = memorySum / float64(len(samples))
	return point
}

func medianAndMAD(values []float64) (float64, float64) {
	if len(values) == 0 {
		return 0, 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	median := statisticsMedian(sorted)
	deviations := make([]float64, 0, len(values))
	for _, value := range values {
		deviations = append(deviations, math.Abs(value-median))
	}
	sort.Float64s(deviations)
	return median, statisticsMedian(deviations)
}

func statisticsMedian(sorted []float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	middle := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle]) / 2
}

// ProcessMetrics 返回进程 CPU 和内存趋势。最近 7 天使用原始采样， 7 天以上使用小时归档和异常事件。
func (service *Service) ProcessMetrics(from, to time.Time) (ProcessMetrics, error) {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return ProcessMetrics{}, errors.New("统计服务尚未初始化")
	}
	if from.After(to) {
		return ProcessMetrics{}, errors.New("开始时间不能晚于结束时间")
	}
	now := service.now()
	retentionFrom := now.Add(-time.Duration(processMetricRetentionDays) * 24 * time.Hour)
	if from.Before(retentionFrom) {
		from = retentionFrom
	}
	if from.After(to) {
		from = to
	}
	span := to.Sub(from)
	result := ProcessMetrics{
		From:      from.Unix(),
		To:        to.Unix(),
		Points:    make([]ProcessMetricPoint, 0),
		Anomalies: make([]ProcessMetricAnomaly, 0),
	}
	rawCutoff := now.Add(-processRawRetention).Add(-time.Minute)
	if from.Before(rawCutoff) {
		result.Granularity = "1h"
		result.BucketSeconds = bucketSecondsHour
		points, anomalies, err := service.queryProcessHourly(from.Unix(), to.Unix(), now.Unix())
		if err != nil {
			return ProcessMetrics{}, err
		}
		result.Points = points
		result.Anomalies = anomalies
	} else {
		bucketSeconds := int64(5 * 60)
		switch {
		case span <= time.Hour:
			result.Granularity = "15s"
			bucketSeconds = int64(processSampleInterval / time.Second)
		case span <= 24*time.Hour:
			result.Granularity = "30s"
			bucketSeconds = bucketSeconds30
		default:
			result.Granularity = "5m"
		}
		result.BucketSeconds = bucketSeconds
		samples, err := service.loadProcessRawSamples(from.Unix(), to.Unix())
		if err != nil {
			return ProcessMetrics{}, err
		}
		result.Points = aggregateProcessSampleSeries(samples, bucketSeconds)
	}
	current, _ := service.latestProcessSample()
	result.Summary = summarizeProcessMetrics(result.Points, current)
	return result, nil
}

func (service *Service) loadProcessRawSamples(from, to int64) ([]ProcessMetricSample, error) {
	rows, err := service.db.sqlDB.Query(
		`SELECT sampled_at, cpu_percent, memory_bytes
		 FROM stat_process_15s
		 WHERE sampled_at >= ? AND sampled_at < ?
		 ORDER BY sampled_at ASC`,
		from,
		to,
	)
	if err != nil {
		return nil, fmt.Errorf("读取进程资源采样失败: %w", err)
	}
	defer rows.Close()
	samples := make([]ProcessMetricSample, 0)
	for rows.Next() {
		var sample ProcessMetricSample
		if err := rows.Scan(&sample.SampledAt, &sample.CPUPercent, &sample.MemoryBytes); err != nil {
			return nil, fmt.Errorf("读取进程资源采样失败: %w", err)
		}
		samples = append(samples, sample)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return samples, nil
}

func aggregateProcessSampleSeries(samples []ProcessMetricSample, bucketSeconds int64) []ProcessMetricPoint {
	if len(samples) == 0 {
		return []ProcessMetricPoint{}
	}
	points := make([]ProcessMetricPoint, 0)
	currentBucket := alignUnix(samples[0].SampledAt, bucketSeconds)
	group := make([]ProcessMetricSample, 0)
	flush := func() {
		if len(group) == 0 {
			return
		}
		points = append(points, aggregateProcessSamples(currentBucket, group))
		group = group[:0]
	}
	for _, sample := range samples {
		bucket := alignUnix(sample.SampledAt, bucketSeconds)
		if bucket != currentBucket {
			flush()
			currentBucket = bucket
		}
		group = append(group, sample)
	}
	flush()
	return points
}

func (service *Service) queryProcessHourly(from, to, now int64) ([]ProcessMetricPoint, []ProcessMetricAnomaly, error) {
	rows, err := service.db.sqlDB.Query(
		`SELECT bucket_start, cpu_avg, cpu_min, cpu_max, cpu_min_at, cpu_max_at,
			memory_avg, memory_min, memory_max, memory_min_at, memory_max_at
		 FROM stat_process_hourly
		 WHERE bucket_start >= ? AND bucket_start < ?
		 ORDER BY bucket_start ASC`,
		from,
		to,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("读取进程资源小时归档失败: %w", err)
	}
	points := make([]ProcessMetricPoint, 0)
	lastHour := int64(0)
	for rows.Next() {
		var point ProcessMetricPoint
		if err := rows.Scan(
			&point.StartedAt,
			&point.CPUAverage,
			&point.CPUMin,
			&point.CPUMax,
			&point.CPUMinAt,
			&point.CPUMaxAt,
			&point.MemoryAverage,
			&point.MemoryMin,
			&point.MemoryMax,
			&point.MemoryMinAt,
			&point.MemoryMaxAt,
		); err != nil {
			rows.Close()
			return nil, nil, fmt.Errorf("读取进程资源小时归档失败: %w", err)
		}
		points = append(points, point)
		if point.StartedAt > lastHour {
			lastHour = point.StartedAt
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}

	anomalyRows, err := service.db.sqlDB.Query(
		`SELECT started_at, ended_at, metric, direction, baseline, value, value_at, sample_count
		 FROM stat_process_anomaly
		 WHERE started_at >= ? AND started_at < ?
		 ORDER BY started_at ASC, metric ASC, direction ASC`,
		from,
		to,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("读取进程资源异常点失败: %w", err)
	}
	anomalies := make([]ProcessMetricAnomaly, 0)
	for anomalyRows.Next() {
		var anomaly ProcessMetricAnomaly
		if err := anomalyRows.Scan(
			&anomaly.StartedAt,
			&anomaly.EndedAt,
			&anomaly.Metric,
			&anomaly.Direction,
			&anomaly.Baseline,
			&anomaly.Value,
			&anomaly.ValueAt,
			&anomaly.SampleCount,
		); err != nil {
			anomalyRows.Close()
			return nil, nil, fmt.Errorf("读取进程资源异常点失败: %w", err)
		}
		anomalies = append(anomalies, anomaly)
	}
	if err := anomalyRows.Err(); err != nil {
		anomalyRows.Close()
		return nil, nil, err
	}
	if err := anomalyRows.Close(); err != nil {
		return nil, nil, err
	}

	nextMissingHour := lastHour + bucketSecondsHour
	if lastHour == 0 {
		nextMissingHour = alignUnix(now, bucketSecondsHour) - processRawRetentionDays*24*bucketSecondsHour
	}
	if from > nextMissingHour {
		nextMissingHour = from
	}
	currentHour := alignUnix(now, bucketSecondsHour)
	if nextMissingHour < currentHour {
		samples, err := service.loadProcessRawSamples(nextMissingHour, to)
		if err != nil {
			return nil, nil, err
		}
		groups := groupProcessSamplesByHour(samples)
		hours := make([]int64, 0, len(groups))
		for hour := range groups {
			if hour < currentHour {
				hours = append(hours, hour)
			}
		}
		sort.Slice(hours, func(left, right int) bool { return hours[left] < hours[right] })
		for _, hour := range hours {
			point, hourAnomalies := analyzeProcessHour(hour, groups[hour])
			points = append(points, point)
			anomalies = append(anomalies, hourAnomalies...)
		}
		sort.Slice(points, func(left, right int) bool { return points[left].StartedAt < points[right].StartedAt })
		sort.Slice(anomalies, func(left, right int) bool {
			if anomalies[left].StartedAt != anomalies[right].StartedAt {
				return anomalies[left].StartedAt < anomalies[right].StartedAt
			}
			return anomalies[left].Metric < anomalies[right].Metric
		})
	}
	return points, anomalies, nil
}

func groupProcessSamplesByHour(samples []ProcessMetricSample) map[int64][]ProcessMetricSample {
	groups := make(map[int64][]ProcessMetricSample)
	for _, sample := range samples {
		hour := alignUnix(sample.SampledAt, bucketSecondsHour)
		groups[hour] = append(groups[hour], sample)
	}
	return groups
}

func (service *Service) latestProcessSample() (ProcessMetricSample, error) {
	var sample ProcessMetricSample
	err := service.db.sqlDB.QueryRow(
		`SELECT sampled_at, cpu_percent, memory_bytes
		 FROM stat_process_15s
		 ORDER BY sampled_at DESC LIMIT 1`,
	).Scan(&sample.SampledAt, &sample.CPUPercent, &sample.MemoryBytes)
	if err != nil {
		return ProcessMetricSample{}, err
	}
	return sample, nil
}

func summarizeProcessMetrics(points []ProcessMetricPoint, current ProcessMetricSample) ProcessMetricSummary {
	summary := ProcessMetricSummary{
		CurrentCPU:       current.CPUPercent,
		CurrentMemory:    current.MemoryBytes,
		CurrentSampledAt: current.SampledAt,
	}
	if len(points) == 0 {
		return summary
	}
	summary.CPUMin = math.Inf(1)
	summary.MemoryMin = math.MaxInt64
	var cpuSum, memorySum float64
	for _, point := range points {
		cpuSum += point.CPUAverage
		memorySum += point.MemoryAverage
		if point.CPUMin < summary.CPUMin {
			summary.CPUMin = point.CPUMin
		}
		if point.CPUMax > summary.CPUMax {
			summary.CPUMax = point.CPUMax
		}
		memoryMin := point.MemoryMin
		if memoryMin < summary.MemoryMin {
			summary.MemoryMin = memoryMin
		}
		if point.MemoryMax > summary.MemoryMax {
			summary.MemoryMax = point.MemoryMax
		}
	}
	summary.CPUAverage = cpuSum / float64(len(points))
	summary.MemoryAverage = memorySum / float64(len(points))
	return summary
}
