package main

import "strconv"

// optionalBool is a flag that is nil until it is given.
type optionalBool struct{ to **bool }

func (o optionalBool) String() string {
	if o.to == nil || *o.to == nil {
		return ""
	}
	return strconv.FormatBool(**o.to)
}

func (o optionalBool) Set(text string) error {
	value, err := strconv.ParseBool(text)
	if err == nil {
		*o.to = &value
	}
	return err
}

func (optionalBool) Type() string { return "bool" }
