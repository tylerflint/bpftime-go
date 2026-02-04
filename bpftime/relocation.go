package bpftime

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/cilium/ebpf/asm"
)

// applyMapRelocations patches map references in BPF instructions with actual FDs.
// This is critical when loading programs - map references must be patched with bpftime FDs.
func applyMapRelocations(insns asm.Instructions, mapFDs map[string]int) error {
	for i := range insns {
		if !insns[i].IsLoadFromMap() {
			continue
		}

		ref := insns[i].Reference()
		if ref == "" {
			continue
		}

		fd, ok := mapFDs[ref]
		if !ok {
			return fmt.Errorf("unknown map: %s", ref)
		}

		// The 64-bit immediate for LDDW instructions is split across two instructions:
		// - First instruction: imm contains lower 32 bits (the FD)
		// - Second instruction: imm contains upper 32 bits (the offset for BTF-based map access)
		//
		// For map FD loads, we need to:
		// 1. Set the lower 32 bits to the map FD
		// 2. Preserve any offset in the upper 32 bits
		//
		// The Constant field combines both: (offset << 32) | fd

		// Preserve offset (upper 32 bits), set FD (lower 32 bits)
		offset := insns[i].Constant >> 32
		insns[i].Constant = (offset << 32) | int64(fd)
	}

	return nil
}

// marshalInstructions converts asm.Instructions to raw bytes for loading.
// Uses little-endian byte order as expected by eBPF.
func marshalInstructions(insns asm.Instructions) ([]byte, error) {
	var buf bytes.Buffer
	if err := insns.Marshal(&buf, binary.LittleEndian); err != nil {
		return nil, fmt.Errorf("failed to marshal instructions: %w", err)
	}
	return buf.Bytes(), nil
}

// ebpfProgramType converts cilium/ebpf ProgramType to bpftime program type.
// The values should match the BPF_PROG_TYPE_* constants.
func ebpfProgramType(pt int) int {
	// The program types are the same numeric values in both
	// cilium/ebpf and bpftime, so we just cast directly
	return pt
}

// ebpfMapType converts cilium/ebpf MapType to bpftime map type.
// The values should match the BPF_MAP_TYPE_* constants.
func ebpfMapType(mt int) int {
	// The map types are the same numeric values in both
	// cilium/ebpf and bpftime, so we just cast directly
	return mt
}
