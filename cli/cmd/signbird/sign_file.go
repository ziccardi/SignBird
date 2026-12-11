package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	signbird "github.com/ziccardi/SignBird/sdk/go"
)

func signFile(ctx context.Context, client *signbird.Client, filename string, options signbird.SignOptions) error {
	target := filename + ".p7m"
	if _, err := os.Lstat(target); err == nil {
		return fmt.Errorf("output already exists: %s", target)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	output, err := os.CreateTemp(filepath.Dir(filename), ".signbird-*.p7m")
	if err != nil {
		return err
	}
	defer os.Remove(output.Name())
	signErr := client.SignP7M(ctx, output, file, options)
	closeErr := output.Close()
	if signErr != nil {
		return signErr
	}
	if closeErr != nil {
		return closeErr
	}
	// Publish the completed file without replacing a concurrent writer's result.
	return os.Link(output.Name(), target)
}
