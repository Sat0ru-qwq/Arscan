package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func newReader() *bufio.Reader {
	return bufio.NewReader(os.Stdin)
}

func readLine(reader *bufio.Reader) string {
	input, _ := reader.ReadString('\n')
	return strings.TrimSpace(input)
}

// showMenu presents a numbered menu. Returns the selected index (0-based).
// Pressing Enter without input returns defaultIdx.
func showMenu(reader *bufio.Reader, title string, options []string, prompt string, defaultIdx int) int {
	fmt.Println()
	fmt.Println(title)
	for i, opt := range options {
		fmt.Printf("  [%d] %s\n", i+1, opt)
	}
	fmt.Printf("%s [default: %d]: ", prompt, defaultIdx+1)
	input := readLine(reader)
	if input == "" {
		return defaultIdx
	}
	if v, err := strconv.Atoi(input); err == nil && v >= 1 && v <= len(options) {
		return v - 1
	}
	return defaultIdx
}

// showMultiSelect presents a numbered menu for multi-selection.
// Returns selected indices (0-based). Enter without input returns all indices.
// Supports comma-separated values (1,2,3) and ranges (1-3).
func showMultiSelect(reader *bufio.Reader, title string, options []string, prompt string) []int {
	fmt.Println()
	fmt.Println(title)
	for i, opt := range options {
		fmt.Printf("  [%d] %s\n", i+1, opt)
	}
	fmt.Printf("%s (default: all, or comma/range e.g. 1,3-5): ", prompt)
	input := readLine(reader)
	if input == "" {
		all := make([]int, len(options))
		for i := range options {
			all[i] = i
		}
		return all
	}

	if strings.ToLower(input) == "a" || strings.ToLower(input) == "all" {
		all := make([]int, len(options))
		for i := range options {
			all[i] = i
		}
		return all
	}

	var selected []int
	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err1 == nil && err2 == nil && start >= 1 && end <= len(options) && start <= end {
				for j := start; j <= end; j++ {
					selected = append(selected, j-1)
				}
			}
		} else {
			if v, err := strconv.Atoi(part); err == nil && v >= 1 && v <= len(options) {
				selected = append(selected, v-1)
			}
		}
	}

	if len(selected) == 0 {
		// default to all
		all := make([]int, len(options))
		for i := range options {
			all[i] = i
		}
		return all
	}
	return selected
}

// showCategorizedMenu presents a menu with grouped options for single selection.
// Returns the selected index (0-based) or -1 for "all".
func showCategorizedMenu(reader *bufio.Reader, title string, categories []string, options []string, itemsPerCategory []int) ([]int, bool) {
	fmt.Println()
	fmt.Println(title)

	idx := 0
	for c, category := range categories {
		fmt.Printf("  %s:\n", category)
		for i := 0; i < itemsPerCategory[c]; i++ {
			fmt.Printf("    [%d] %s\n", idx+1, options[idx])
			idx++
		}
	}

	fmt.Printf("\n  [a] All of the above")
	fmt.Printf("\nEnter choices (comma/range separated, or 'a' for all): ")
	input := readLine(reader)

	if input == "" || strings.ToLower(input) == "a" || strings.ToLower(input) == "all" {
		all := make([]int, len(options))
		for i := range options {
			all[i] = i
		}
		return all, true
	}

	var selected []int
	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err1 == nil && err2 == nil && start >= 1 && end <= len(options) && start <= end {
				for j := start; j <= end; j++ {
					selected = append(selected, j-1)
				}
			}
		} else {
			if v, err := strconv.Atoi(part); err == nil && v >= 1 && v <= len(options) {
				selected = append(selected, v-1)
			}
		}
	}

	if len(selected) == 0 {
		all := make([]int, len(options))
		for i := range options {
			all[i] = i
		}
		return all, true
	}
	return selected, false
}

// hasInteractiveFlag checks if args request interactive mode
func hasInteractiveFlag(args []string) bool {
	for _, a := range args {
		if a == "-i" || a == "--interactive" {
			return true
		}
	}
	return false
}
