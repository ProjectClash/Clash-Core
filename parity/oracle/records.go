package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	D "github.com/miekg/dns"
)

// RecordCases is one file of records of DNS, written as a zone has them.
type RecordCases struct {
	Records []string `json:"records"`
}

// RecordAnswers is what the reference makes of them.
type RecordAnswers struct {
	Reference string         `json:"reference"`
	Records   []RecordAnswer `json:"records"`
}

// RecordAnswer is a message with one record, and how the API shows what is in it.
type RecordAnswer struct {
	Record  string `json:"record"`
	Message string `json:"message"`
	Data    string `json:"data"`
}

func answerRecords(cases *RecordCases, reference string) (*RecordAnswers, error) {
	answers := &RecordAnswers{Reference: reference}
	var problems []error
	for _, text := range cases.Records {
		record, err := D.NewRR(text)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", text, err))
			continue
		}
		message := &D.Msg{Answer: []D.RR{record}}
		bytes, err := message.Pack()
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", text, err))
			continue
		}
		read := &D.Msg{}
		if err := read.Unpack(bytes); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", text, err))
			continue
		}
		record = read.Answer[0]
		answers.Records = append(answers.Records, RecordAnswer{
			Record:  text,
			Message: base64.StdEncoding.EncodeToString(bytes),
			Data:    strings.TrimPrefix(record.String(), record.Header().String()),
		})
	}
	return answers, errors.Join(problems...)
}
