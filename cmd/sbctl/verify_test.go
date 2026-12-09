package main

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"

	"github.com/foxboron/go-uefi/efi/efitest"
	"github.com/foxboron/go-uefi/efivarfs/testfs"
	"github.com/foxboron/sbctl/config"
	"github.com/spf13/cobra"
)

// Read the fixtures when the package loads: tests that run commands with
// Landlock enabled restrict this process before later tests start.
var (
	verifyEventlog = mustBytes("../../tests/tpm_eventlogs/t480s_eventlog")
	verifyPECOFF   = mustBytes("../../tests/binaries/test.pecoff")
)

func TestVerifyExitCode(t *testing.T) {
	mapfs := fstest.MapFS{
		systemEventlog:       {Data: verifyEventlog},
		"/boot/test.efi":     {Data: verifyPECOFF},
		"/boot/unsigned.efi": {Data: verifyPECOFF},
	}

	conf := config.DefaultConfig()
	conf.Landlock = false
	conf.Files = []*config.FileConfig{
		{
			Path:   "/boot/test.efi",
			Output: "/boot/signed.efi",
		},
	}

	state := &config.State{
		Fs: efitest.FromMapFS(mapfs),
		Efivarfs: testfs.NewTestFS().
			With(efitest.SetUpModeOn(),
				mapfs,
			).
			Open(),
		Config: conf,
	}

	enrollKeysCmdOptions.IgnoreImmutable = true

	if err := SetupInstallation(state); err != nil {
		t.Fatalf("failed running SetupInstallation: %v", err)
	}

	t.Setenv("ESP_PATH", "/boot")
	cmd := &cobra.Command{}
	cmd.SetContext(context.WithValue(context.Background(), stateDataKey{}, state))

	for _, tc := range []struct {
		file string
		want error
	}{
		{"/boot/signed.efi", nil},
		{"/boot/unsigned.efi", ErrSilent},
		{"/boot/missing.efi", ErrSilent},
	} {
		verifiedFiles = nil
		_, err := captureOutput(func() error {
			return RunVerify(cmd, []string{tc.file})
		})
		if !errors.Is(err, tc.want) {
			t.Errorf("verify %s: got error %v, want %v", tc.file, err, tc.want)
		}
	}
}
