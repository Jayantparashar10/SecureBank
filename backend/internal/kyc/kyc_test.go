package kyc

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

// Samples are generated, never real documents.
func samplePNG(t *testing.T) []byte {
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	img.Set(1, 1, color.RGBA{200, 0, 0, 255})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func sampleJPEG(t *testing.T) []byte {
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, 8, 8)), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const samplePDF = "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n"

func pdfWith(body string) []byte {
	return []byte("%PDF-1.4\n1 0 obj << " + body + " >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n")
}

func TestInspectAcceptsOnlyPDFJPEGAndPNG(t *testing.T) {
	for want, data := range map[string][]byte{"application/pdf": []byte(samplePDF), "image/jpeg": sampleJPEG(t), "image/png": samplePNG(t)} {
		if got, err := Inspect(data); err != nil || got != want {
			t.Errorf("%s sample: %q, %v", want, got, err)
		}
	}
	for name, data := range map[string][]byte{
		"PHP script":          []byte("<?php system($_GET['c']); ?>"),
		"Windows executable":  append([]byte("MZ\x90\x00\x03\x00\x00\x00"), bytes.Repeat([]byte{0}, 64)...),
		"ELF executable":      []byte("\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 64)),
		"HTML":                []byte("<!doctype html><script>alert(1)</script>"),
		"SVG":                 []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`),
		"GIF":                 []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"),
		"ZIP":                 []byte("PK\x03\x04" + strings.Repeat("\x00", 26)),
		"PDF magic not first": []byte("MZ" + samplePDF),
		"PNG magic truncated": {0x89, 0x50, 0x4E, 0x47},
		"empty":               {},
	} {
		if _, err := Inspect(data); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Inspect(append([]byte(samplePDF), make([]byte, MaxFileSize)...)); err != ErrTooLarge {
		t.Errorf("over 4 MB: %v, want ErrTooLarge", err)
	}
}

func TestActivePDFsAreRejected(t *testing.T) {
	for name, body := range map[string]string{
		"JavaScript action":      "/OpenAction << /S /JavaScript /JS (app.alert(1)) >>",
		"JS only":                "/AA << /O << /JS (this.exportDataObject()) >> >>",
		"Launch action":          "/OpenAction << /S /Launch /F (cmd.exe) >>",
		"embedded file":          "/Names << /EmbeddedFiles << /Names [(x.exe) 3 0 R] >> >> /Type /EmbeddedFile",
		"hex-escaped JavaScript": "/OpenAction << /S /J#61vaScript >>",
		"fully escaped JS":       "/AA << /O << /#4A#53 (x) >> >>",
	} {
		if _, err := Inspect(pdfWith(body)); err != errActivePDF {
			t.Errorf("%s: %v, want rejected as active", name, err)
		}
	}
	if _, err := Inspect(pdfWith("/Type /Catalog /Title (A #hashtag in text)")); err != nil {
		t.Errorf("plain PDF with a # in text rejected: %v", err)
	}
}
