//go:build integration
// +build integration

package main

import (
	"os"
	"testing"

	"github.com/foxboron/sbctl/tests/utils"
	"github.com/hugelgupf/vmtest/guest"
	. "github.com/onsi/gomega"
)

func TestSignVerify(t *testing.T) {
	g := NewWithT(t)

	guest.SkipIfNotInVM(t)

	// The VM has no lsblk, so point sbctl at a fixed ESP location
	g.Expect(os.Setenv("ESP_PATH", "/testdata")).To(Succeed())

	g.Expect(utils.Exec("sbctl create-keys --config /testdata/sbctl.conf")).To(Succeed())

	out, err := utils.ExecWithOutput("sbctl sign /testdata/bzImage --config /testdata/sbctl.conf -o /testdata/bzImage.signed")
	g.Expect(err).ToNot(HaveOccurred(), out)
	g.Expect(out).To(Equal("✓ Signed /testdata/bzImage.signed\n"))

	out, err = utils.ExecWithOutput("sbctl verify --config /testdata/sbctl.conf /testdata/bzImage.signed")
	g.Expect(err).ToNot(HaveOccurred(), out)
	g.Expect(out).To(Equal("✓ /testdata/bzImage.signed is signed\n"))

	out, err = utils.ExecWithOutput("sbctl sign /testdata/bzImage -s --config /testdata/sbctl.conf -o /testdata/bzImage.signed")
	g.Expect(err).ToNot(HaveOccurred(), out)
	g.Expect(out).To(Equal("File has already been signed /testdata/bzImage.signed\n"))
}
