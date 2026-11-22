// Enum helpers for the statistics types declared in stat.go; keep in sync with its ENUM comments.

package model

import "fmt"

const (
	// StatValueTypeInteger is a StatValueType of type integer.
	StatValueTypeInteger StatValueType = "integer"
	// StatValueTypeDecimal is a StatValueType of type decimal.
	StatValueTypeDecimal StatValueType = "decimal"
	// StatValueTypeDuration is a StatValueType of type duration.
	StatValueTypeDuration StatValueType = "duration"
	// StatValueTypePercent is a StatValueType of type percent.
	StatValueTypePercent StatValueType = "percent"
)

const (
	// StatStatusActive is a StatStatus of type active.
	StatStatusActive StatStatus = "active"
	// StatStatusArchived is a StatStatus of type archived.
	StatStatusArchived StatStatus = "archived"
)

// StatValueTypeNames returns all valid StatValueType values.
func StatValueTypeNames() []string {
	return []string{
		string(StatValueTypeInteger),
		string(StatValueTypeDecimal),
		string(StatValueTypeDuration),
		string(StatValueTypePercent),
	}
}

// StatStatusNames returns all valid StatStatus values.
func StatStatusNames() []string {
	return []string{
		string(StatStatusActive),
		string(StatStatusArchived),
	}
}

// String implements the Stringer interface.
func (x StatValueType) String() string { return string(x) }

// IsValid reports whether x is one of the allowed StatValueType values.
func (x StatValueType) IsValid() bool {
	switch x {
	case StatValueTypeInteger, StatValueTypeDecimal, StatValueTypeDuration, StatValueTypePercent:
		return true
	default:
		return false
	}
}

// ParseStatValueType converts a string to StatValueType.
func ParseStatValueType(name string) (StatValueType, error) {
	value := StatValueType(name)
	if !value.IsValid() {
		return "", fmt.Errorf("not a valid StatValueType: %s", name)
	}
	return value, nil
}

// String implements the Stringer interface.
func (x StatStatus) String() string { return string(x) }

// IsValid reports whether x is one of the allowed StatStatus values.
func (x StatStatus) IsValid() bool {
	switch x {
	case StatStatusActive, StatStatusArchived:
		return true
	default:
		return false
	}
}

// ParseStatStatus converts a string to StatStatus.
func ParseStatStatus(name string) (StatStatus, error) {
	value := StatStatus(name)
	if !value.IsValid() {
		return "", fmt.Errorf("not a valid StatStatus: %s", name)
	}
	return value, nil
}
