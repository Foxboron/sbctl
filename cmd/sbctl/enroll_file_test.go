package main

import (
	"testing"
	"testing/fstest"

	"github.com/foxboron/go-uefi/efi/efitest"
	"github.com/foxboron/sbctl"
	"github.com/foxboron/sbctl/backend"
	"github.com/foxboron/sbctl/config"
)

// setupEnrollFileState creates a test state using the shared filesystem.
func setupEnrollFileState(t *testing.T) *config.State {
	t.Helper()

	testMapFS := fstest.MapFS{
		systemEventlog:          {Data: mustBytes("../../tests/tpm_eventlogs/t480s_eventlog")},
		"/source/source.efi":    {Data: mustBytes("../../tests/binaries/test.pecoff")},
		"/boot/destination.efi": {Data: mustBytes("../../tests/binaries/test.pecoff")},
		"/boot/test.efi":        {Data: mustBytes("../../tests/binaries/test.pecoff")},
		"/boot/new.efi":         {Data: mustBytes("../../tests/binaries/test.pecoff")},
		"/var/lib/sbctl/files.json": {Data: []byte(`{
			"/boot/test.efi": {
					"file": "/boot/test.efi",
					"output_file": "/boot/test.efi"
			},
			"/source/source.efi": {
					"file": "/source/source.efi",
					"output_file": "/boot/destination.efi"
			}
	}`)},
	}

	cmd := SetFS(
		testMapFS,
		efitest.SetUpModeOn(),
	)

	state := cmd.Context().Value(stateDataKey{}).(*config.State)

	// Disable landlock in tests
	state.Config.Landlock = false

	// Ignore immutable in enroll-keys
	enrollKeysCmdOptions.IgnoreImmutable = true

	err := SetupInstallation(state)
	if err != nil {
		t.Fatalf("failed running SetupInstallation: %v", err)
	}

	// SetFS doesn't initialize Yubikey (only main() does in production)
	state.Yubikey = &config.YubikeyReader{}
	kh, err := backend.GetKeyHierarchy(state.Fs, state)
	if err != nil {
		t.Fatalf("can't get key hierarchy: %v", err)
	}
	if err := sbctl.Sign(state, kh, "/boot/new.efi", output, false); err != nil {
		t.Fatalf("failed to sign file: %v", err)
	}

	return state
}

func TestEnrollFile(t *testing.T) {
	state := setupEnrollFileState(t)

	for _, tc := range []struct {
		name        string
		inputPath   string
		outputPath  string
		expectedMsg string
		expectError bool
	}{
		{
			name:        "non-existent-input",
			inputPath:   "/boot/notexist.efi",
			outputPath:  "",
			expectedMsg: "/boot/notexist.efi does not exist",
			expectError: true,
		},
		{
			name:        "non-existent-output",
			inputPath:   "/boot/test.efi",
			outputPath:  "/boot/nonexistent.efi",
			expectedMsg: "/boot/nonexistent.efi does not exist",
			expectError: true,
		},
		{
			name:        "already-enrolled",
			inputPath:   "/boot/test.efi",
			outputPath:  "",
			expectedMsg: "File has already been enrolled /boot/test.efi",
			expectError: true,
		},
		{
			name: "same-input-different-output",

			inputPath:   "/source/source.efi",
			outputPath:  "/boot/destination.efi",
			expectedMsg: "File has already been enrolled /source/source.efi",
			expectError: true,
		},
		{
			name:        "unsigned-file",
			inputPath:   "/boot/destination.efi",
			outputPath:  "",
			expectedMsg: "/boot/destination.efi: file is not signed",
			expectError: true,
		},
		{
			name:        "signed-file-default-output",
			inputPath:   "/boot/new.efi",
			outputPath:  "",
			expectError: false,
		},
		{
			name:        "signed-file-custom-output",
			inputPath:   "/source/source.efi",
			outputPath:  "/boot/new.efi",
			expectError: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := enrollFile(tc.inputPath, tc.outputPath, state)

			if tc.expectError {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if err.Error() != tc.expectedMsg {
					t.Fatalf("expected error %q, got %q", tc.expectedMsg, err.Error())
				}
			} else {
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}

				// Verify the database entry was persisted
				files, err := sbctl.ReadFileDatabase(state.Fs, state.Config.FilesDb)
				if err != nil {
					t.Fatalf("failed to read database after enrollment: %v", err)
				}

				entry, ok := files[tc.inputPath]
				if !ok {
					t.Fatalf("expected entry for %q in database after enrollment", tc.inputPath)
				}
				if entry.File != tc.inputPath {
					t.Fatalf("expected File to be %q, got %q", tc.inputPath, entry.File)
				}
				if tc.outputPath == "" && entry.OutputFile != tc.inputPath {
					t.Fatalf("expected OutputFile to be %q, got %q", tc.inputPath, entry.OutputFile)
				}
				if tc.outputPath != "" && entry.OutputFile != tc.outputPath {
					t.Fatalf("expected OutputFile to be %q, got %q", tc.outputPath, entry.OutputFile)
				}
			}
		})
	}
}
