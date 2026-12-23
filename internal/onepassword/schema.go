package onepassword

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// RedactedSchemaSummary captures structural JSON key paths, observed value
// types, and safe low-cardinality structural enum values from Events API v3
// responses. No identifiers, names, emails, IPs, locations, user agents,
// tokens, or diff values are ever retained.
type RedactedSchemaSummary struct {
	EventCount       int                 `json:"event_count"`
	InsertTimeOrder  string              `json:"insert_time_order"`
	FieldTypes       map[string][]string `json:"field_types"`
	FieldPresence    map[string]int      `json:"field_presence"`
	ObservedEnums    map[string][]string `json:"observed_enums"`
	TargetNestedKeys map[string][]string `json:"target_nested_keys"`
}

// safeEnumPaths enumerates ONLY bounded structural vocabulary paths whose
// string values are safe to report during a redacted schema probe.
var safeEnumPaths = map[string]struct{}{
	"category":                                {},
	"action":                                  {},
	"actor.type":                              {},
	"context.origin":                          {},
	"diff.type":                               {},
	"outcome.result":                          {},
	"outcome.reason":                          {},
	"targets[].type":                          {},
	"targets[].vault.type":                    {},
	"targets[].vault.type_description":        {},
	"targets[].account.state":                 {},
	"targets[].account.state_description":     {},
	"targets[].account.type":                  {},
	"targets[].account.type_description":      {},
	"targets[].api_access_token.subject_type": {},
	"targets[].sign_in.stage":                 {},
}

// SummarizeRedactedSchema inspects raw Events API v3 event JSON objects and
// returns a strictly redacted structural summary suitable for confirming
// undocumented wire shapes without exposing tenant data.
func SummarizeRedactedSchema(events []json.RawMessage) (RedactedSchemaSummary, error) {
	summary := RedactedSchemaSummary{
		EventCount:       len(events),
		InsertTimeOrder:  "insufficient_events",
		FieldTypes:       make(map[string][]string),
		FieldPresence:    make(map[string]int),
		ObservedEnums:    make(map[string][]string),
		TargetNestedKeys: make(map[string][]string),
	}

	typeSets := make(map[string]map[string]struct{})
	enumSets := make(map[string]map[string]struct{})
	targetNestedSets := make(map[string]map[string]struct{})
	insertTimes := make([]string, 0, len(events))

	for i, raw := range events {
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return RedactedSchemaSummary{}, fmt.Errorf("onepassword schema: decode event %d: %w", i, err)
		}
		if ts, ok := obj["insert_time"].(string); ok && ts != "" {
			insertTimes = append(insertTimes, ts)
		}

		seenInEvent := make(map[string]struct{})
		walkValue("", obj, typeSets, enumSets, seenInEvent, 0)
		for path := range seenInEvent {
			summary.FieldPresence[path]++
		}

		// Record target type -> nested object keys (keys only, never values).
		if rawTargets, ok := obj["targets"].([]any); ok {
			for _, elem := range rawTargets {
				tm, ok := elem.(map[string]any)
				if !ok {
					continue
				}
				tType, _ := tm["type"].(string)
				if tType == "" {
					tType = "<empty>"
				}
				if targetNestedSets[tType] == nil {
					targetNestedSets[tType] = make(map[string]struct{})
				}
				for k, v := range tm {
					if k == "type" || k == "id" {
						continue
					}
					if nested, isObj := v.(map[string]any); isObj {
						for nk := range nested {
							targetNestedSets[tType][k+"."+nk] = struct{}{}
						}
					} else {
						targetNestedSets[tType][k] = struct{}{}
					}
				}
			}
		}
	}

	summary.InsertTimeOrder = classifyOrder(insertTimes)
	for path, set := range typeSets {
		summary.FieldTypes[path] = sortedKeys(set)
	}
	for path, set := range enumSets {
		summary.ObservedEnums[path] = sortedKeys(set)
	}
	for tType, set := range targetNestedSets {
		summary.TargetNestedKeys[tType] = sortedKeys(set)
	}

	return summary, nil
}

const maxWalkDepth = 8

func walkValue(
	path string,
	val any,
	typeSets map[string]map[string]struct{},
	enumSets map[string]map[string]struct{},
	seenInEvent map[string]struct{},
	depth int,
) {
	if depth > maxWalkDepth {
		return
	}
	if path != "" {
		seenInEvent[path] = struct{}{}
		addSet(typeSets, path, jsonTypeName(val))
	}

	// Never walk inside diff.old_value or diff.new_value so arbitrary user/policy
	// keys cannot leak through field names.
	if path == "diff.old_value" || path == "diff.new_value" {
		return
	}

	switch typed := val.(type) {
	case map[string]any:
		for k, child := range typed {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			walkValue(childPath, child, typeSets, enumSets, seenInEvent, depth+1)
		}
	case []any:
		elemPath := path + "[]"
		for _, elem := range typed {
			walkValue(elemPath, elem, typeSets, enumSets, seenInEvent, depth+1)
		}
	case string:
		if _, allowed := safeEnumPaths[path]; allowed {
			cleaned := strings.TrimSpace(typed)
			if cleaned != "" && len(cleaned) <= 64 {
				addSet(enumSets, path, cleaned)
			}
		}
	}
}

func jsonTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}

func addSet(m map[string]map[string]struct{}, key, item string) {
	if m[key] == nil {
		m[key] = make(map[string]struct{})
	}
	m[key][item] = struct{}{}
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func classifyOrder(timestamps []string) string {
	if len(timestamps) < 2 {
		return "insufficient_events"
	}
	asc := true
	desc := true
	prev, prevErr := time.Parse(time.RFC3339Nano, timestamps[0])
	for i := 1; i < len(timestamps); i++ {
		curr, err := time.Parse(time.RFC3339Nano, timestamps[i])
		var order int
		if prevErr == nil && err == nil {
			order = curr.Compare(prev)
		} else {
			// Preserve lexical ordering for pairs with a malformed timestamp.
			order = strings.Compare(timestamps[i], timestamps[i-1])
		}
		prev, prevErr = curr, err
		if order < 0 {
			asc = false
		}
		if order > 0 {
			desc = false
		}
	}
	switch {
	case asc && desc:
		return "equal"
	case asc:
		return "ascending"
	case desc:
		return "descending"
	default:
		return "mixed"
	}
}

// SortedFieldPaths returns all observed structural paths in deterministic order.
func (s RedactedSchemaSummary) SortedFieldPaths() []string {
	paths := make([]string, 0, len(s.FieldTypes))
	for p := range s.FieldTypes {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	return paths
}
