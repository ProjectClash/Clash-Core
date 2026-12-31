package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/config"
)

// ProfileCases is one file of profiles, by name.
type ProfileCases struct {
	Profiles map[string]string `json:"profiles"`
}

// ProfileAnswers is what the reference reads in them.
type ProfileAnswers struct {
	Reference string                   `json:"reference"`
	Profiles  map[string]ProfileAnswer `json:"profiles"`
}

// ProfileAnswer is either the error a profile is refused with, or the fields that are not what they are without it. For
// the empty profile, those are all fields that are not empty.
type ProfileAnswer struct {
	Error  string `json:"error,omitempty"`
	Fields any    `json:"fields,omitempty"`
}

func answerProfiles(cases *ProfileCases, reference string) (*ProfileAnswers, error) {
	geodata.SetGeodataMode(false)
	empty, err := fields(config.DefaultRawConfig())
	if err != nil {
		return nil, err
	}
	answers := &ProfileAnswers{Reference: reference, Profiles: map[string]ProfileAnswer{}}
	for _, name := range sortedKeys(cases.Profiles) {
		profile, err := config.UnmarshalRawConfig([]byte(cases.Profiles[name]))
		if err != nil {
			answers.Profiles[name] = ProfileAnswer{Error: err.Error()}
			continue
		}
		read, err := fields(profile)
		if err != nil {
			return nil, err
		}
		if cases.Profiles[name] == "" {
			answers.Profiles[name] = ProfileAnswer{Fields: solid(read)}
			continue
		}
		answers.Profiles[name] = ProfileAnswer{Fields: difference(empty, read)}
	}
	return answers, nil
}

func fields(profile *config.RawConfig) (any, error) {
	for _, list := range [][]map[string]any{profile.Proxy, profile.ProxyGroup, profile.Listeners} {
		for _, item := range list {
			nameKeys(item)
		}
	}
	for _, group := range []map[string]map[string]any{profile.ProxyProvider, profile.RuleProvider} {
		for _, item := range group {
			nameKeys(item)
		}
	}
	nameKeys(profile.Hosts)
	text, err := json.Marshal(profile)
	if err != nil {
		return nil, err
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(string(text)))
	decoder.UseNumber()
	err = decoder.Decode(&value)
	return clean(value), err
}

// nameKeys makes text of the keys that are none, which JSON does not have.
func nameKeys(value any) any {
	switch value := value.(type) {
	case []any:
		for index, item := range value {
			value[index] = nameKeys(item)
		}
	case map[string]any:
		for key, item := range value {
			value[key] = nameKeys(item)
		}
	case map[any]any:
		result := map[string]any{}
		for key, item := range value {
			result[fmt.Sprint(key)] = nameKeys(item)
		}
		return result
	}
	return value
}

// clean leaves out of every map what is nothing or holds nothing. An empty list and none are the same to the core.
func clean(value any) any {
	switch value := value.(type) {
	case []any:
		for index, item := range value {
			value[index] = clean(item)
		}
		if len(value) == 0 {
			return nil
		}
	case map[string]any:
		for key, item := range value {
			if value[key] = clean(item); value[key] == nil {
				delete(value, key)
			}
		}
		if len(value) == 0 {
			return nil
		}
	}
	return value
}

// difference returns what of `now` was not there before. What was there and is empty now comes out as null.
func difference(before, now any) any {
	if isEmpty(before) && isEmpty(now) || reflect.DeepEqual(before, now) {
		return nil
	}
	old, isMap := before.(map[string]any)
	fields, stillMap := now.(map[string]any)
	if !isMap || !stillMap {
		if isEmpty(now) {
			return nil
		}
		return now
	}
	result := map[string]any{}
	for key, value := range fields {
		if isEmpty(old[key]) && isEmpty(value) || reflect.DeepEqual(old[key], value) {
			continue
		}
		result[key] = difference(old[key], value)
	}
	for key, value := range old {
		if _, ok := fields[key]; !ok && !isEmpty(value) {
			result[key] = nil
		}
	}
	return result
}

// solid leaves out every field that is empty.
func solid(value any) any {
	fields, isMap := value.(map[string]any)
	if !isMap {
		return value
	}
	result := map[string]any{}
	for key, value := range fields {
		if !isEmpty(value) {
			result[key] = solid(value)
		}
	}
	return result
}

// isEmpty takes nothing and zero for the same, as some fields are left out when they are zero.
func isEmpty(value any) bool {
	switch value := value.(type) {
	case nil:
		return true
	case bool:
		return !value
	case string:
		return value == ""
	case json.Number:
		return value == "0"
	case []any:
		return len(value) == 0
	case map[string]any:
		for _, inner := range value {
			if !isEmpty(inner) {
				return false
			}
		}
		return true
	}
	return false
}
