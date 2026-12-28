package stats

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"
)

func TestAnalyzeProcessHourFindsHighAndLowEvents(t *testing.T) {
	hour := int64(1_900_000_000)
	hour = alignUnix(hour, bucketSecondsHour)
	samples := make([]ProcessMetricSample, 0, 240)
	for index := 0; index < 240; index++ {
		samples = append(samples, ProcessMetricSample{
			SampledAt:   hour + int64(index)*15,
			CPUPercent:  10,
			MemoryBytes: 100 << 20,
		})
	}
	samples[10].CPUPercent = 40
	samples[10].MemoryBytes = 250 << 20
	samples[11].CPUPercent = 40
	samples[11].MemoryBytes = 250 << 20
	samples[200].CPUPercent = 0
	samples[200].MemoryBytes = 50 << 20

	point, anomalies := analyzeProcessHour(hour, samples)
	if point.StartedAt != hour || len(anomalies) != 4 {
		t.Fatalf("进程小时分析结果 point=%#v anomalies=%#v", point, anomalies)
	}
	events := make(map[string]ProcessMetricAnomaly, len(anomalies))
	for _, anomaly := range anomalies {
		events[anomaly.Metric+"-"+anomaly.Direction] = anomaly
	}
	cpuHigh := events["cpu-high"]
	if cpuHigh.StartedAt != samples[10].SampledAt ||
		cpuHigh.EndedAt != samples[11].SampledAt+15 ||
		cpuHigh.Value != 40 ||
		cpuHigh.SampleCount != 2 {
		t.Fatalf("CPU 突增事件 = %#v", cpuHigh)
	}
	cpuLow := events["cpu-low"]
	if cpuLow.StartedAt != samples[200].SampledAt ||
		cpuLow.EndedAt != samples[200].SampledAt+15 ||
		cpuLow.Value != 0 ||
		cpuLow.SampleCount != 1 {
		t.Fatalf("CPU 突降事件 = %#v", cpuLow)
	}
	memoryHigh := events["memory-high"]
	if memoryHigh.Value != float64(250<<20) || memoryHigh.SampleCount != 2 {
		t.Fatalf("内存突增事件 = %#v", memoryHigh)
	}
	memoryLow := events["memory-low"]
	if memoryLow.Value != float64(50<<20) || memoryLow.SampleCount != 1 {
		t.Fatalf("内存突降事件 = %#v", memoryLow)
	}
}

func TestProcessMetricArchiveQueryAndRetention(t *testing.T) {
	database, err := OpenDatabase(filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	defer database.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service := NewService(database, logger)
	currentHour := alignUnix(1_900_000_000, bucketSecondsHour)
	now := time.Unix(currentHour+1800, 0).Local()
	service.now = func() time.Time { return now }

	oldHour := currentHour - 8*24*bucketSecondsHour
	oldSampleAt := oldHour + 30
	recentSampleAt := currentHour + 1785
	for index := 0; index < 240; index++ {
		cpu := 10.0
		memory := int64(100 << 20)
		if index == 10 || index == 11 {
			cpu = 40
			memory = 250 << 20
		}
		if _, err := database.sqlDB.Exec(
			`INSERT INTO stat_process_15s (sampled_at, cpu_percent, memory_bytes) VALUES (?, ?, ?)`,
			oldHour+int64(index)*15,
			cpu,
			memory,
		); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.sqlDB.Exec(
		`INSERT INTO stat_process_15s (sampled_at, cpu_percent, memory_bytes) VALUES (?, ?, ?)`,
		recentSampleAt, 8.0, int64(80<<20),
	); err != nil {
		t.Fatal(err)
	}
	if err := service.rollupProcessSamples(now); err != nil {
		t.Fatalf("rollupProcessSamples() error = %v", err)
	}
	var sampleCount int64
	if err := database.sqlDB.QueryRow(
		`SELECT sample_count FROM stat_process_hourly WHERE bucket_start = ?`,
		oldHour,
	).Scan(&sampleCount); err != nil {
		t.Fatal(err)
	}
	if sampleCount != 240 {
		t.Fatalf("小时归档样本数 = %d", sampleCount)
	}
	var anomalyCount int
	if err := database.sqlDB.QueryRow(
		`SELECT COUNT(*) FROM stat_process_anomaly WHERE bucket_start = ?`,
		oldHour,
	).Scan(&anomalyCount); err != nil {
		t.Fatal(err)
	}
	if anomalyCount != 2 {
		t.Fatalf("小时异常事件数 = %d", anomalyCount)
	}

	historicHour := currentHour - 100*24*bucketSecondsHour
	if _, err := database.sqlDB.Exec(
		`INSERT INTO stat_process_hourly (
			bucket_start, cpu_avg, cpu_min, cpu_max, cpu_min_at, cpu_max_at,
			memory_avg, memory_min, memory_max, memory_min_at, memory_max_at, sample_count
		) VALUES (?, 5, 5, 5, ?, ?, 1, 1, 1, ?, ?, 1)`,
		historicHour, historicHour, historicHour, historicHour, historicHour,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := database.sqlDB.Exec(
		`INSERT INTO stat_process_anomaly (
			bucket_start, started_at, ended_at, metric, direction, baseline, value, value_at, sample_count
		) VALUES (?, ?, ?, 'cpu', 'high', 5, 20, ?, 1)`,
		historicHour, historicHour, historicHour+15, historicHour,
	); err != nil {
		t.Fatal(err)
	}
	if err := service.prune(now); err != nil {
		t.Fatalf("prune() error = %v", err)
	}
	var rawCount int
	if err := database.sqlDB.QueryRow(
		`SELECT COUNT(*) FROM stat_process_15s WHERE sampled_at = ?`,
		oldSampleAt,
	).Scan(&rawCount); err != nil {
		t.Fatal(err)
	}
	if rawCount != 0 {
		t.Fatal("超过 7 天的原始进程采样应被删除")
	}
	if err := database.sqlDB.QueryRow(
		`SELECT COUNT(*) FROM stat_process_15s WHERE sampled_at = ?`,
		recentSampleAt,
	).Scan(&rawCount); err != nil {
		t.Fatal(err)
	}
	if rawCount != 1 {
		t.Fatal("最近 7 天的原始进程采样不应被删除")
	}
	if err := database.sqlDB.QueryRow(
		`SELECT COUNT(*) FROM stat_process_hourly WHERE bucket_start = ?`,
		historicHour,
	).Scan(&rawCount); err != nil {
		t.Fatal(err)
	}
	if rawCount != 0 {
		t.Fatal("超过 90 天的小时归档应被删除")
	}
	if err := database.sqlDB.QueryRow(
		`SELECT COUNT(*) FROM stat_process_anomaly WHERE bucket_start = ?`,
		historicHour,
	).Scan(&rawCount); err != nil {
		t.Fatal(err)
	}
	if rawCount != 0 {
		t.Fatal("超过 90 天的进程异常事件应被删除")
	}

	archiveQuery, err := service.ProcessMetrics(now.Add(-9*24*time.Hour), now)
	if err != nil {
		t.Fatalf("ProcessMetrics(archive) error = %v", err)
	}
	if archiveQuery.Granularity != "1h" || len(archiveQuery.Points) != 1 ||
		archiveQuery.Points[0].StartedAt != oldHour || len(archiveQuery.Anomalies) != 2 {
		t.Fatalf("进程小时归档查询 = %#v", archiveQuery)
	}
	rawQuery, err := service.ProcessMetrics(now.Add(-time.Minute), now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ProcessMetrics(raw) error = %v", err)
	}
	if rawQuery.Granularity != "15s" || len(rawQuery.Points) != 1 ||
		rawQuery.Points[0].CPUAverage != 8 ||
		rawQuery.Summary.CurrentMemory != 80<<20 {
		t.Fatalf("进程原始查询 = %#v", rawQuery)
	}
}

type fakeProcessMetricCollector struct {
	sample ProcessMetricSample
}

func (collector fakeProcessMetricCollector) Sample(time.Time) (ProcessMetricSample, error) {
	return collector.sample, nil
}

func TestSampleProcessMetricsStoresRawSample(t *testing.T) {
	database, err := OpenDatabase(filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	service := NewService(database, slog.New(slog.NewTextHandler(io.Discard, nil)))
	service.processCollector = fakeProcessMetricCollector{sample: ProcessMetricSample{
		SampledAt:   1_800_000_000,
		CPUPercent:  12.5,
		MemoryBytes: 64 << 20,
	}}
	service.sampleProcessMetrics(time.Unix(1_800_000_000, 0))
	var cpu float64
	var memory int64
	if err := database.sqlDB.QueryRow(
		`SELECT cpu_percent, memory_bytes FROM stat_process_15s WHERE sampled_at = ?`,
		1_800_000_000,
	).Scan(&cpu, &memory); err != nil {
		t.Fatal(err)
	}
	if cpu != 12.5 || memory != 64<<20 {
		t.Fatalf("进程采样 = cpu %v memory %d", cpu, memory)
	}
}
