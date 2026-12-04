// make-intunewin builds a Win32 .intunewin package (same format as
// IntuneWinAppUtil.exe) on any OS. No external tools (openssl) required.
//
// Usage: make-intunewin <source_dir> <setup_file> <output.intunewin> <work_dir>
//
// Format: outer zip (stored) containing
//
//	IntuneWinPackage/Contents/IntunePackage.intunewin  = HMAC(32) | IV(16) | AES-256-CBC(zip of source_dir)
//	IntuneWinPackage/Metadata/Detection.xml
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const chunk = 8 * 1024 * 1024

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}

func check(err error) {
	if err != nil {
		die("error: %v", err)
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func xmlEscape(s string) string {
	var buf bytes.Buffer
	xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// countingWriter counts bytes passing through to w.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// cbcWriter encrypts a stream with AES-CBC and PKCS7 padding (applied on Close).
type cbcWriter struct {
	out  io.Writer
	mode cipher.BlockMode
	buf  []byte // pending plaintext (< 1 block after each Write)
	tmp  []byte
}

func newCBCWriter(out io.Writer, key, iv []byte) (*cbcWriter, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &cbcWriter{out: out, mode: cipher.NewCBCEncrypter(block, iv)}, nil
}

func (c *cbcWriter) Write(p []byte) (int, error) {
	total := len(p)
	c.buf = append(c.buf, p...)
	full := len(c.buf) - len(c.buf)%aes.BlockSize
	if full > 0 {
		if cap(c.tmp) < full {
			c.tmp = make([]byte, full)
		}
		dst := c.tmp[:full]
		c.mode.CryptBlocks(dst, c.buf[:full])
		if _, err := c.out.Write(dst); err != nil {
			return 0, err
		}
		c.buf = append(c.buf[:0], c.buf[full:]...)
	}
	return total, nil
}

func (c *cbcWriter) Close() error {
	pad := aes.BlockSize - len(c.buf)%aes.BlockSize
	c.buf = append(c.buf, bytes.Repeat([]byte{byte(pad)}, pad)...)
	dst := make([]byte, len(c.buf))
	c.mode.CryptBlocks(dst, c.buf)
	_, err := c.out.Write(dst)
	c.buf = c.buf[:0]
	return err
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, err := rand.Read(b)
	check(err)
	return b
}

// zipSource writes a deflate (level 6) zip of every regular file under src to w.
// Order matches Python's os.walk with sorted dirs/files: a directory's files
// first, then its subdirectories.
func zipSource(src string, w io.Writer) (int, error) {
	z := zip.NewWriter(w)
	z.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, 6)
	})
	n := 0
	var walk func(dir string) error
	walk = func(dir string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		var files, dirs []string
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			if e.IsDir() {
				dirs = append(dirs, p)
				continue
			}
			// follow symlinks to files (like Python); skip symlinked dirs / specials
			info, err := os.Stat(p)
			if err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				files = append(files, p)
			}
		}
		sort.Strings(files)
		sort.Strings(dirs)
		for _, p := range files {
			if err := addFile(z, src, p); err != nil {
				return err
			}
			n++
			if n%1000 == 0 {
				fmt.Printf("  %d files\n", n)
			}
		}
		for _, d := range dirs {
			if err := walk(d); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(src); err != nil {
		return n, err
	}
	return n, z.Close()
}

func addFile(z *zip.Writer, root, p string) error {
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return err
	}
	hdr, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	hdr.Name = filepath.ToSlash(rel)
	hdr.Method = zip.Deflate
	w, err := z.CreateHeader(hdr)
	if err != nil {
		return err
	}
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.CopyBuffer(w, f, make([]byte, 1<<20))
	return err
}

func run(src, setup, out, work string) {
	src, err := filepath.Abs(src)
	check(err)
	if st, err := os.Stat(filepath.Join(src, setup)); err != nil || !st.Mode().IsRegular() {
		die("setup file %s not found in %s", setup, src)
	}
	check(os.MkdirAll(work, 0o755))
	encPath := filepath.Join(work, "IntunePackage.intunewin")

	key, macKey, iv := randBytes(32), randBytes(32), randBytes(16)

	// Single streaming pass:
	//   zip -> [sha256 of plaintext, size counter] -> AES-CBC -> [HMAC, CRC32] -> file
	encFile, err := os.Create(encPath)
	check(err)
	defer os.Remove(encPath)
	bw := bufio.NewWriterSize(encFile, chunk)

	header := make([]byte, 32+16) // HMAC placeholder | IV
	copy(header[32:], iv)
	_, err = bw.Write(header)
	check(err)

	mac := hmac.New(sha256.New, macKey)
	mac.Write(iv)
	cipherOut := io.MultiWriter(bw, mac)
	enc, err := newCBCWriter(cipherOut, key, iv)
	check(err)

	sha := sha256.New()
	plain := &countingWriter{w: io.MultiWriter(enc, sha)}
	plainBuf := bufio.NewWriterSize(plain, chunk)

	fmt.Println("zipping + encrypting source...")
	n, err := zipSource(src, plainBuf)
	check(err)
	check(plainBuf.Flush())
	check(enc.Close())
	check(bw.Flush())

	size := plain.n
	digest := sha.Sum(nil)
	tag := mac.Sum(nil)
	fmt.Printf("inner zip: %d files, %d bytes\n", n, size)

	_, err = encFile.WriteAt(tag, 0)
	check(err)
	check(encFile.Close())

	// CRC32 over the final encrypted file (needed for the stored outer entry).
	encSize, encCRC := crcFile(encPath)

	detection := fmt.Sprintf(`<ApplicationInfo xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ToolVersion="1.8.6.0">
  <Name>%[1]s</Name>
  <UnencryptedContentSize>%[2]d</UnencryptedContentSize>
  <FileName>IntunePackage.intunewin</FileName>
  <SetupFile>%[1]s</SetupFile>
  <EncryptionInfo>
    <EncryptionKey>%[3]s</EncryptionKey>
    <MacKey>%[4]s</MacKey>
    <InitializationVector>%[5]s</InitializationVector>
    <Mac>%[6]s</Mac>
    <ProfileIdentifier>ProfileVersion1</ProfileIdentifier>
    <FileDigest>%[7]s</FileDigest>
    <FileDigestAlgorithm>SHA256</FileDigestAlgorithm>
  </EncryptionInfo>
</ApplicationInfo>`, xmlEscape(setup), size, b64(key), b64(macKey), b64(iv), b64(tag), b64(digest))

	// Outer package: stored entries with sizes/CRC in the local headers (zip64 as needed).
	fmt.Println("writing outer package...")
	outFile, err := os.Create(out)
	check(err)
	ow := bufio.NewWriterSize(outFile, chunk)
	z := zip.NewWriter(ow)
	now := time.Now()

	xb := []byte(detection)
	w, err := z.CreateRaw(&zip.FileHeader{
		Name: "IntuneWinPackage/Metadata/Detection.xml", Method: zip.Store, Modified: now,
		CRC32: crc32.ChecksumIEEE(xb), CompressedSize64: uint64(len(xb)), UncompressedSize64: uint64(len(xb)),
	})
	check(err)
	_, err = w.Write(xb)
	check(err)

	w, err = z.CreateRaw(&zip.FileHeader{
		Name: "IntuneWinPackage/Contents/IntunePackage.intunewin", Method: zip.Store, Modified: now,
		CRC32: encCRC, CompressedSize64: uint64(encSize), UncompressedSize64: uint64(encSize),
	})
	check(err)
	ef, err := os.Open(encPath)
	check(err)
	_, err = io.CopyBuffer(w, ef, make([]byte, chunk))
	ef.Close()
	check(err)

	check(z.Close())
	check(ow.Flush())
	check(outFile.Close())

	st, err := os.Stat(out)
	check(err)
	fmt.Printf("done: %s (%d bytes)\n", out, st.Size())
}

func crcFile(p string) (int64, uint32) {
	f, err := os.Open(p)
	check(err)
	defer f.Close()
	h := crc32.NewIEEE()
	n, err := io.CopyBuffer(h, f, make([]byte, chunk))
	check(err)
	return n, h.Sum32()
}

func main() {
	if len(os.Args) != 5 {
		die("usage: %s <source_dir> <setup_file> <output.intunewin> <work_dir>", filepath.Base(os.Args[0]))
	}
	run(os.Args[1], os.Args[2], os.Args[3], os.Args[4])
}
