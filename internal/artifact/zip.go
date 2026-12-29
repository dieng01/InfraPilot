package artifact

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

const (
	MaxArchiveBytes          int64 = 50 * 1024 * 1024
	MaxExpandedBytes         int64 = 250 * 1024 * 1024
	MaxEntryBytes            int64 = 64 * 1024 * 1024
	MaxEntries                     = 10000
	MaxCompressionRatio            = 100
	maxCentralDirectoryBytes       = 4 * 1024 * 1024
)

type ZipStats struct {
	FileCount         int
	ExpandedSizeBytes int64
}

func ValidateZip(reader io.ReaderAt, size int64) (ZipStats, error) {
	if size <= 0 || size > MaxArchiveBytes {
		return ZipStats{}, errors.New("ZIP archive size is outside the allowed limit")
	}
	entryCount, err := centralDirectoryEntryCount(reader, size)
	if err != nil {
		return ZipStats{}, err
	}
	if entryCount == 0 || entryCount > MaxEntries {
		return ZipStats{}, fmt.Errorf("ZIP archive must contain 1 to %d entries", MaxEntries)
	}
	archive, err := zip.NewReader(reader, size)
	if err != nil {
		return ZipStats{}, fmt.Errorf("invalid ZIP archive: %w", err)
	}
	if len(archive.File) != entryCount {
		return ZipStats{}, errors.New("ZIP central directory entry count mismatch")
	}

	type archivePath struct {
		name string
		dir  bool
	}
	paths := make(map[string]archivePath, len(archive.File))
	stats := ZipStats{}
	for _, file := range archive.File {
		name, isDir, err := validateEntryName(file.Name, file.Mode().IsDir())
		if err != nil {
			return ZipStats{}, err
		}
		key := strings.ToLower(name)
		if _, exists := paths[key]; exists {
			return ZipStats{}, fmt.Errorf("ZIP archive contains duplicate path %q", file.Name)
		}
		paths[key] = archivePath{name: name, dir: isDir}
		if file.Flags&1 != 0 {
			return ZipStats{}, fmt.Errorf("ZIP archive contains encrypted entry %q", file.Name)
		}
		mode := file.Mode()
		if !mode.IsRegular() && !mode.IsDir() {
			return ZipStats{}, fmt.Errorf("ZIP archive contains unsupported special file %q", file.Name)
		}
		if isDir {
			if file.UncompressedSize64 != 0 {
				return ZipStats{}, fmt.Errorf("ZIP directory entry %q contains data", file.Name)
			}
			continue
		}
		if file.UncompressedSize64 > uint64(MaxEntryBytes) {
			return ZipStats{}, fmt.Errorf("ZIP entry %q exceeds the per-file expanded size limit", file.Name)
		}
		if file.UncompressedSize64 > uint64(MaxExpandedBytes-stats.ExpandedSizeBytes) {
			return ZipStats{}, errors.New("ZIP archive exceeds the expanded size limit")
		}
		if file.UncompressedSize64 > 0 &&
			(file.CompressedSize64 == 0 || file.UncompressedSize64 > file.CompressedSize64*MaxCompressionRatio) {
			return ZipStats{}, fmt.Errorf("ZIP entry %q exceeds the compression ratio limit", file.Name)
		}

		entry, err := file.Open()
		if err != nil {
			return ZipStats{}, fmt.Errorf("open ZIP entry %q: %w", file.Name, err)
		}
		actualSize, copyErr := io.Copy(io.Discard, io.LimitReader(entry, int64(file.UncompressedSize64)+1))
		closeErr := entry.Close()
		if copyErr != nil {
			return ZipStats{}, fmt.Errorf("read ZIP entry %q: %w", file.Name, copyErr)
		}
		if closeErr != nil {
			return ZipStats{}, fmt.Errorf("close ZIP entry %q: %w", file.Name, closeErr)
		}
		if actualSize != int64(file.UncompressedSize64) {
			return ZipStats{}, fmt.Errorf("ZIP entry %q size does not match its directory metadata", file.Name)
		}
		if actualSize > MaxExpandedBytes-stats.ExpandedSizeBytes {
			return ZipStats{}, errors.New("ZIP archive exceeds the expanded size limit")
		}
		stats.FileCount++
		stats.ExpandedSizeBytes += actualSize
	}
	if stats.FileCount == 0 {
		return ZipStats{}, errors.New("ZIP archive must contain at least one regular file")
	}
	for _, entry := range paths {
		parent := path.Dir(entry.name)
		for parent != "." {
			if parentEntry, exists := paths[strings.ToLower(parent)]; exists && !parentEntry.dir {
				return ZipStats{}, fmt.Errorf("ZIP path %q is nested under a file entry", entry.name)
			}
			parent = path.Dir(parent)
		}
	}
	return stats, nil
}

func centralDirectoryEntryCount(reader io.ReaderAt, size int64) (int, error) {
	const (
		endSignature    = 0x06054b50
		endRecordLength = 22
		maxCommentSize  = 65535
	)
	tailLength := int64(endRecordLength + maxCommentSize)
	if size < tailLength {
		tailLength = size
	}
	tail := make([]byte, tailLength)
	n, err := reader.ReadAt(tail, size-tailLength)
	if n != len(tail) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return 0, fmt.Errorf("read ZIP end record: %w", err)
	}
	for offset := len(tail) - endRecordLength; offset >= 0; offset-- {
		if binary.LittleEndian.Uint32(tail[offset:offset+4]) != endSignature {
			continue
		}
		commentLength := int(binary.LittleEndian.Uint16(tail[offset+20 : offset+22]))
		if offset+endRecordLength+commentLength != len(tail) {
			continue
		}
		diskNumber := binary.LittleEndian.Uint16(tail[offset+4 : offset+6])
		directoryDisk := binary.LittleEndian.Uint16(tail[offset+6 : offset+8])
		diskEntries := binary.LittleEndian.Uint16(tail[offset+8 : offset+10])
		totalEntries := binary.LittleEndian.Uint16(tail[offset+10 : offset+12])
		directorySize := binary.LittleEndian.Uint32(tail[offset+12 : offset+16])
		directoryOffset := binary.LittleEndian.Uint32(tail[offset+16 : offset+20])
		if diskNumber != 0 || directoryDisk != 0 || diskEntries != totalEntries {
			return 0, errors.New("multi-disk ZIP archives are not supported")
		}
		if totalEntries == ^uint16(0) || directorySize == ^uint32(0) || directoryOffset == ^uint32(0) {
			return 0, errors.New("ZIP64 archives are not supported")
		}
		if directorySize > maxCentralDirectoryBytes {
			return 0, errors.New("ZIP central directory exceeds the allowed size")
		}
		endOffset := size - tailLength + int64(offset)
		if int64(directoryOffset)+int64(directorySize) != endOffset {
			return 0, errors.New("ZIP central directory bounds are invalid")
		}
		return int(totalEntries), nil
	}
	return 0, errors.New("ZIP end record is missing or malformed")
}

func validateEntryName(name string, modeDirectory bool) (string, bool, error) {
	isDir := strings.HasSuffix(name, "/") || modeDirectory
	rawName := strings.TrimSuffix(name, "/")
	if rawName == "" || strings.ContainsAny(rawName, "\\:\x00") || path.IsAbs(rawName) {
		return "", false, fmt.Errorf("ZIP archive contains an unsafe path %q", name)
	}
	for _, part := range strings.Split(rawName, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false, fmt.Errorf("ZIP archive contains an unsafe path %q", name)
		}
	}
	clean := path.Clean(rawName)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false, fmt.Errorf("ZIP archive contains an unsafe path %q", name)
	}
	if strings.HasSuffix(name, "/") != modeDirectory {
		return "", false, fmt.Errorf("ZIP directory entry %q has an invalid name", name)
	}
	return clean, isDir, nil
}
