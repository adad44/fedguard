package rules

import (
	"math"
	"regexp"
	"strings"
)

func findLineForMatch(lines []string, re *regexp.Regexp) int {
	for i, line := range lines {
		if re.MatchString(line) {
			return i + 1
		}
	}
	return 0
}

func containsAnyFold(text string, terms ...string) bool {
	lower := strings.ToLower(text)
	for _, t := range terms {
		if strings.Contains(lower, strings.ToLower(t)) {
			return true
		}
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := map[rune]float64{}
	for _, r := range s {
		freq[r]++
	}
	var ent float64
	length := float64(len(s))
	for _, c := range freq {
		p := c / length
		ent -= p * math.Log2(p)
	}
	return ent
}
