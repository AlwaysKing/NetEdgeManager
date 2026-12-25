package certmanager

import (
	"fmt"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

const (
	certificateIssueTotalSteps     = 5
	certificateIssueStepInitialize = 1
	certificateIssueStepPrepare    = 2
	certificateIssueStepPresent    = 3
	certificateIssueStepValidate   = 4
	certificateIssueStepSave       = 5
)

type progressChallengeProvider struct {
	provider      challenge.Provider
	onPresent     func()
	onPresentDone func()
}

func certificateIssueProgress(step int, label string) string {
	return fmt.Sprintf("%d/%d %s", step, certificateIssueTotalSteps, label)
}

func (manager *Manager) progressChallengeProvider(id int, provider challenge.Provider, presentLabel, waitLabel string) challenge.Provider {
	return &progressChallengeProvider{
		provider: provider,
		onPresent: func() {
			manager.setRuntimeProgress(id, certificateIssueProgress(certificateIssueStepPresent, presentLabel))
		},
		onPresentDone: func() {
			manager.setRuntimeProgress(id, certificateIssueProgress(certificateIssueStepValidate, waitLabel))
		},
	}
}

func (provider *progressChallengeProvider) Present(domain, token, keyAuth string) error {
	if provider.onPresent != nil {
		provider.onPresent()
	}
	err := provider.provider.Present(domain, token, keyAuth)
	if err == nil && provider.onPresentDone != nil {
		provider.onPresentDone()
	}
	return err
}

func (provider *progressChallengeProvider) CleanUp(domain, token, keyAuth string) error {
	return provider.provider.CleanUp(domain, token, keyAuth)
}

func (provider *progressChallengeProvider) Timeout() (time.Duration, time.Duration) {
	if timed, ok := provider.provider.(challenge.ProviderTimeout); ok {
		return timed.Timeout()
	}
	return dns01.DefaultPropagationTimeout, dns01.DefaultPollingInterval
}

func (manager *Manager) setRuntimeProgress(id int, message string) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if _, exists := manager.certificateByIDLocked(id); !exists {
		return
	}
	state := manager.runtime[id]
	if state.Status != StatusIssuing {
		return
	}
	state.Message = truncateText(message, maxStatusMessageLength)
	state.UpdatedAt = time.Now()
	manager.runtime[id] = state
}
