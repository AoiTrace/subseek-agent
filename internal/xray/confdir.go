package xray

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// MergeConfDir scans all *.json files in dir in lexical order and merges them into
// a single Xray JSON configuration (inbounds/outbounds deduplicated by tag, later
// file wins; routing.rules concatenated). Returns (mergedJSON, fileCount, error).
func MergeConfDir(dir string) ([]byte, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("read confdir %s: %w", dir, err)
	}

	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, 0, nil
	}

	merged := make(map[string]any)
	inboundsByTag := make(map[string]map[string]any)
	var inboundOrder []string
	var anonInbounds []map[string]any

	outboundsByTag := make(map[string]map[string]any)
	var outboundOrder []string
	var anonOutbounds []map[string]any

	var routingRules []any
	var routingBase map[string]any

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, 0, fmt.Errorf("read %s: %w", f, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, 0, fmt.Errorf("parse %s: %w", f, err)
		}

		for k, v := range doc {
			switch k {
			case "inbounds":
				arr, ok := v.([]any)
				if !ok {
					continue
				}
				for _, item := range arr {
					m, ok := item.(map[string]any)
					if !ok {
						continue
					}
					tag, _ := m["tag"].(string)
					if tag != "" {
						if _, exists := inboundsByTag[tag]; !exists {
							inboundOrder = append(inboundOrder, tag)
						}
						inboundsByTag[tag] = m
					} else {
						anonInbounds = append(anonInbounds, m)
					}
				}
			case "outbounds":
				arr, ok := v.([]any)
				if !ok {
					continue
				}
				for _, item := range arr {
					m, ok := item.(map[string]any)
					if !ok {
						continue
					}
					tag, _ := m["tag"].(string)
					if tag != "" {
						if _, exists := outboundsByTag[tag]; !exists {
							outboundOrder = append(outboundOrder, tag)
						}
						outboundsByTag[tag] = m
					} else {
						anonOutbounds = append(anonOutbounds, m)
					}
				}
			case "routing":
				rm, ok := v.(map[string]any)
				if !ok {
					continue
				}
				if routingBase == nil {
					routingBase = make(map[string]any)
				}
				for rk, rv := range rm {
					if rk == "rules" {
						if rules, ok := rv.([]any); ok {
							routingRules = append(routingRules, rules...)
						}
					} else {
						routingBase[rk] = rv
					}
				}
			default:
				merged[k] = v
			}
		}
	}

	if len(inboundOrder) > 0 || len(anonInbounds) > 0 {
		list := make([]any, 0, len(inboundOrder)+len(anonInbounds))
		for _, tag := range inboundOrder {
			list = append(list, inboundsByTag[tag])
		}
		for _, m := range anonInbounds {
			list = append(list, m)
		}
		merged["inbounds"] = list
	}
	if len(outboundOrder) > 0 || len(anonOutbounds) > 0 {
		list := make([]any, 0, len(outboundOrder)+len(anonOutbounds))
		for _, tag := range outboundOrder {
			list = append(list, outboundsByTag[tag])
		}
		for _, m := range anonOutbounds {
			list = append(list, m)
		}
		merged["outbounds"] = list
	}
	if routingBase != nil || len(routingRules) > 0 {
		if routingBase == nil {
			routingBase = make(map[string]any)
		}
		if len(routingRules) > 0 {
			routingBase["rules"] = routingRules
		}
		merged["routing"] = routingBase
	}

	out, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, 0, fmt.Errorf("marshal merged config: %w", err)
	}
	return out, len(files), nil
}
