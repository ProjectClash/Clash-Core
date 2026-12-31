package main

import (
	"fmt"
	"reflect"

	"github.com/metacubex/mihomo/adapter/provider"
	"go.yaml.in/yaml/v3"
)

// ExpressionCases is one file of expressions of `override-expr`.
type ExpressionCases struct {
	// Proxy is what each of them changes, as YAML.
	Proxy       string   `json:"proxy"`
	Expressions []string `json:"expressions"`
}

// ExpressionAnswers is what the reference makes of them, in the same order.
type ExpressionAnswers struct {
	Reference   string             `json:"reference"`
	Expressions []ExpressionAnswer `json:"expressions"`
}

// ExpressionAnswer is why an expression fails, or what it changes.
type ExpressionAnswer struct {
	Error string `json:"error,omitempty"`
	// Errors are those of which chance picks one.
	Errors []string `json:"errors,omitempty"`
	// Set holds the fields that are new or no longer the same. A float is a map of its own, to tell it from an integer.
	Set  map[string]any `json:"set,omitempty"`
	Gone []string       `json:"gone,omitempty"`
}

func answerExpressions(cases *ExpressionCases, reference string) (*ExpressionAnswers, error) {
	answers := &ExpressionAnswers{Reference: reference}
	for _, source := range cases.Expressions {
		answer, err := applyOften(cases.Proxy, source)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}
		answers.Expressions = append(answers.Expressions, answer)
	}
	return answers, nil
}

// applyOften applies an expression again and again, as Go goes through a map in any order.
func applyOften(proxy, source string) (ExpressionAnswer, error) {
	first, err := applyExpression(proxy, source)
	if err != nil {
		return first, err
	}
	errs := map[string]bool{first.Error: true}
	for try := 0; try < 20 || len(errs) > 1 && try < 400; try++ {
		again, err := applyExpression(proxy, source)
		if err != nil {
			return again, err
		}
		if reflect.DeepEqual(first, again) {
			continue
		}
		if first.Error == "" || again.Error == "" {
			return again, errChance
		}
		errs[again.Error] = true
	}
	if len(errs) > 1 {
		return ExpressionAnswer{Errors: sortedKeys(errs)}, nil
	}
	return first, nil
}

func applyExpression(proxy, source string) (answer ExpressionAnswer, err error) {
	defer func() {
		if why := recover(); why != nil {
			answer = ExpressionAnswer{Error: fmt.Sprintf("the reference crashes: %v", why)}
		}
	}()
	before, after := map[string]any{}, map[string]any{}
	if err := yaml.Unmarshal([]byte(proxy), &before); err != nil {
		return answer, err
	}
	if err := yaml.Unmarshal([]byte(proxy), &after); err != nil {
		return answer, err
	}
	expression, err := provider.NewOverrideExpr(source)
	if err == nil {
		err = expression.Apply(after)
	}
	if err != nil {
		return ExpressionAnswer{Error: err.Error()}, nil
	}
	for _, name := range sortedKeys(before) {
		if _, kept := after[name]; !kept {
			answer.Gone = append(answer.Gone, name)
		}
	}
	for name, value := range after {
		old, known := before[name]
		if known && reflect.DeepEqual(typed(old), typed(value)) {
			continue
		}
		if answer.Set == nil {
			answer.Set = map[string]any{}
		}
		answer.Set[name] = typed(value)
	}
	return answer, nil
}

// typed writes a value so that JSON keeps its type.
func typed(value any) any {
	switch value := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))
		for name, one := range value {
			out[name] = typed(one)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for index, one := range value {
			out[index] = typed(one)
		}
		return out
	case float32, float64:
		return map[string]any{"float": fmt.Sprint(value)}
	case nil, bool, string, int, int64, uint64:
		return value
	default:
		return map[string]any{"other": fmt.Sprint(value)}
	}
}
