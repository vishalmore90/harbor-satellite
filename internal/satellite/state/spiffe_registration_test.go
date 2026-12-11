package state

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/container-registry/harbor-satellite/internal/shared/logger"
	"github.com/container-registry/harbor-satellite/pkg/config"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func newTestAuditLogger(t *testing.T) (*logger.AuditLogger, string) {
	t.Helper()
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	audit, err := logger.NewAuditLogger(logger.AuditConfig{
		Enabled: true,
		Syslog: logger.SyslogConfig{
			Enabled: true,
			Target:  logger.SyslogTargetFile,
			File: logger.SyslogFileConfig{
				Path:       auditPath,
				MaxSizeMB:  1,
				MaxBackups: 1,
				MaxAgeDays: 1,
			},
		},
	}, logger.ComponentSatellite)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = audit.Reconfigure(logger.AuditConfig{})
	})
	return audit, auditPath
}

func readAuditRecords(t *testing.T, auditPath string) []logger.Record {
	t.Helper()
	data, err := os.ReadFile(auditPath)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	records := make([]logger.Record, 0, len(lines))
	for _, line := range lines {
		idx := strings.Index(line, "{")
		require.NotEqual(t, -1, idx, "expected JSON payload in syslog line %q", line)
		var rec logger.Record
		require.NoError(t, json.Unmarshal([]byte(line[idx:]), &rec))
		records = append(records, rec)
	}
	return records
}

func TestSpiffeZtrProcess_Execute_OverridesHarborURLAndAudits(t *testing.T) {
	dir := t.TempDir()
	cm, err := config.NewConfigManager(
		filepath.Join(dir, "config.json"),
		filepath.Join(dir, "prev_config.json"),
		"",
		"https://gc.example.com",
		true,
		&config.Config{
			AppConfig: config.AppConfig{
				GroundControlURL:  "https://gc.example.com",
				HarborRegistryURL: "https://edge-harbor.example.com",
				SPIFFE:            config.SPIFFEConfig{Enabled: true},
			},
		},
	)
	require.NoError(t, err)

	audit, auditPath := newTestAuditLogger(t)
	nop := zerolog.Nop()
	ctx := context.WithValue(context.Background(), logger.LoggerKey, &nop)
	ctx = logger.WithAuditLogger(ctx, audit)

	proc := &SpiffeZtrProcess{
		name: config.SPIFFEZTRConfigJobName,
		mu:   &sync.Mutex{},
		Done: make(chan struct{}, 1),
		cm:   cm,
		registerFunc: func(_ context.Context, _ *zerolog.Logger) (string, config.StateConfig, error) {
			return "spiffe://harbor-satellite.local/satellite/region/us/sat-1", config.StateConfig{
				StateURL: "http://harbor-core:8080/satellite/satellite-state/sat-1/state:latest",
				RegistryCredentials: config.RegistryCredentials{
					URL:      "http://harbor-core:8080",
					Username: "robot$sat-1",
					Password: "secret",
				},
			}, nil
		},
	}

	require.NoError(t, proc.Execute(ctx))

	// Verify persisted StateConfig has overridden Harbor URLs.
	require.Equal(t, "https://edge-harbor.example.com", cm.GetSourceRegistryURL())
	require.Equal(t, "https://edge-harbor.example.com/satellite/satellite-state/sat-1/state:latest", cm.GetStateURL())

	reloaded, err := os.ReadFile(filepath.Join(dir, "config.json"))
	require.NoError(t, err)
	var diskCfg config.Config
	require.NoError(t, json.Unmarshal(reloaded, &diskCfg))
	require.Equal(t, config.URL("https://edge-harbor.example.com"), diskCfg.StateConfig.RegistryCredentials.URL)
	require.Equal(t, "https://edge-harbor.example.com/satellite/satellite-state/sat-1/state:latest", diskCfg.StateConfig.StateURL)

	// Verify OpRegister success audit event was emitted.
	records := readAuditRecords(t, auditPath)
	require.Len(t, records, 1)
	require.Equal(t, logger.OpRegister, records[0].Operation)
	require.Equal(t, logger.ResSatellite, records[0].ResourceType)
	require.Equal(t, logger.OutcomeSuccess, records[0].Outcome)
	require.Equal(t, "spiffe://harbor-satellite.local/satellite/region/us/sat-1", records[0].Actor)
	require.Equal(t, "spiffe_ztr", records[0].Details["flow"])
	require.Equal(t, "https://gc.example.com", records[0].Details["ground_control_url"])
}

func TestSpiffeZtrProcess_Execute_AuditsFailures(t *testing.T) {
	t.Run("registration error", func(t *testing.T) {
		dir := t.TempDir()
		cm, err := config.NewConfigManager(
			filepath.Join(dir, "config.json"),
			filepath.Join(dir, "prev_config.json"),
			"",
			"https://gc.example.com",
			true,
			&config.Config{
				AppConfig: config.AppConfig{
					GroundControlURL: "https://gc.example.com",
					SPIFFE:           config.SPIFFEConfig{Enabled: true},
				},
			},
		)
		require.NoError(t, err)

		audit, auditPath := newTestAuditLogger(t)
		nop := zerolog.Nop()
		ctx := context.WithValue(context.Background(), logger.LoggerKey, &nop)
		ctx = logger.WithAuditLogger(ctx, audit)

		proc := &SpiffeZtrProcess{
			name: config.SPIFFEZTRConfigJobName,
			mu:   &sync.Mutex{},
			Done: make(chan struct{}, 1),
			cm:   cm,
			registerFunc: func(_ context.Context, _ *zerolog.Logger) (string, config.StateConfig, error) {
				return "spiffe://harbor-satellite.local/satellite/region/us/sat-1", config.StateConfig{}, errors.New("connection refused")
			},
		}

		err = proc.Execute(ctx)
		require.Error(t, err)

		records := readAuditRecords(t, auditPath)
		require.Len(t, records, 1)
		require.Equal(t, logger.OpRegister, records[0].Operation)
		require.Equal(t, logger.OutcomeFailure, records[0].Outcome)
		require.Equal(t, logger.ReasonRegistrationFailed, records[0].Reason)
		require.Equal(t, "spiffe_ztr", records[0].Details["flow"])
	})

	t.Run("invalid state auth config", func(t *testing.T) {
		dir := t.TempDir()
		cm, err := config.NewConfigManager(
			filepath.Join(dir, "config.json"),
			filepath.Join(dir, "prev_config.json"),
			"",
			"https://gc.example.com",
			true,
			&config.Config{
				AppConfig: config.AppConfig{
					GroundControlURL: "https://gc.example.com",
					SPIFFE:           config.SPIFFEConfig{Enabled: true},
				},
			},
		)
		require.NoError(t, err)

		audit, auditPath := newTestAuditLogger(t)
		nop := zerolog.Nop()
		ctx := context.WithValue(context.Background(), logger.LoggerKey, &nop)
		ctx = logger.WithAuditLogger(ctx, audit)

		proc := &SpiffeZtrProcess{
			name: config.SPIFFEZTRConfigJobName,
			mu:   &sync.Mutex{},
			Done: make(chan struct{}, 1),
			cm:   cm,
			registerFunc: func(_ context.Context, _ *zerolog.Logger) (string, config.StateConfig, error) {
				return "spiffe://harbor-satellite.local/satellite/region/us/sat-1", config.StateConfig{}, nil
			},
		}

		err = proc.Execute(ctx)
		require.ErrorContains(t, err, "invalid state auth config")

		records := readAuditRecords(t, auditPath)
		require.Len(t, records, 1)
		require.Equal(t, logger.OpRegister, records[0].Operation)
		require.Equal(t, logger.OutcomeFailure, records[0].Outcome)
		require.Equal(t, logger.ReasonInvalidStateAuthConfig, records[0].Reason)
		require.Equal(t, "spiffe_ztr", records[0].Details["flow"])
	})
}
