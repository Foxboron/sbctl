package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/foxboron/go-uefi/authenticode"
	"github.com/foxboron/sbctl"
	"github.com/foxboron/sbctl/backend"
	"github.com/foxboron/sbctl/config"
	"github.com/foxboron/sbctl/hierarchy"
	"github.com/foxboron/sbctl/logging"
	"github.com/spf13/cobra"
)

func enrollFile(inputPath, outputPath string, state *config.State) error {
	// Ensure we have absolute paths
	file, err := filepath.Abs(inputPath)
	if err != nil {
		return err
	}

	// Check input file exists before we do anything
	if _, err := state.Fs.Stat(file); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s does not exist", file)
		}
		return fmt.Errorf("failed stat of file: %w", err)
	}

	var outputFile string
	if outputPath == "" {
		outputFile = file
	} else {
		outputFile, err = filepath.Abs(outputPath)
		if err != nil {
			return err
		}

		// Check output file exists before we do anything
		if _, err := state.Fs.Stat(outputFile); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s does not exist", outputFile)
			}
			return fmt.Errorf("failed stat of file: %w", err)
		}
	}

	// Read existing database entries
	files, err := sbctl.ReadFileDatabase(state.Fs, state.Config.FilesDb)
	if err != nil {
		return fmt.Errorf("couldn't open database %s: %w", state.Config.FilesDb, err)
	}

	// Check if file is already enrolled with the same output path
	if entry, ok := files[file]; ok && entry.OutputFile == outputFile {
		return fmt.Errorf("File has already been enrolled %s", file)
	}

	kh, err := backend.GetKeyHierarchy(state.Fs, state)
	if err != nil {
		return err
	}
	// If the GetKeyHierarchy call opens a Yubikey, ensure it is closed properly at the end
	defer state.Yubikey.Close()

	// Verify the file is already signed with our keys
	ok, err := sbctl.VerifyFile(state, kh, hierarchy.Db, outputFile)
	if errors.Is(err, authenticode.ErrNoValidSignatures) {
		return fmt.Errorf("%s: file is not signed with the enrolled keys", outputFile)
	}
	if err != nil {
		return fmt.Errorf("%s: failed to verify signature: %w", outputFile, err)
	}
	if !ok {
		return fmt.Errorf("%s: file is not signed", outputFile)
	}

	// Add or update the entry in the database
	files[file] = &sbctl.SigningEntry{File: file, OutputFile: outputFile}
	if err := sbctl.WriteFileDatabase(state.Fs, state.Config.FilesDb, files); err != nil {
		return err
	}

	logging.Ok("Enrolled %s", outputFile)
	return nil
}

var enrollFileCmd = &cobra.Command{
	Use:   "enroll-file",
	Short: "Enroll an already-signed file to the database",
	RunE: func(cmd *cobra.Command, args []string) error {
		state := cmd.Context().Value(stateDataKey{}).(*config.State)

		if len(args) < 1 {
			logging.Print("Requires a file to enroll\n")
			os.Exit(1)
		}

		return enrollFile(args[0], output, state)
	},
}

func enrollFileCmdFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVarP(&output, "output", "o", "", "output filename. Default uses the same file")
}

func init() {
	enrollFileCmdFlags(enrollFileCmd)
	CliCommands = append(CliCommands, cliCommand{
		Cmd: enrollFileCmd,
	})
}
