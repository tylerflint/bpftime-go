package bpftime

import (
	"debug/elf"
	"fmt"
)

// resolveSymbolOffset finds the offset of a symbol in an ELF executable.
// It checks dynamic symbols first (for shared libraries), then regular symbols.
func resolveSymbolOffset(executable, symbol string) (uint64, error) {
	f, err := elf.Open(executable)
	if err != nil {
		return 0, fmt.Errorf("failed to open ELF file %s: %w", executable, err)
	}
	defer f.Close()

	// Check dynamic symbols first (shared libraries)
	dynsyms, err := f.DynamicSymbols()
	if err == nil {
		for _, sym := range dynsyms {
			if sym.Name == symbol {
				return sym.Value, nil
			}
		}
	}

	// Fall back to regular symbols
	syms, err := f.Symbols()
	if err == nil {
		for _, sym := range syms {
			if sym.Name == symbol {
				return sym.Value, nil
			}
		}
	}

	return 0, fmt.Errorf("symbol %s not found in %s", symbol, executable)
}
