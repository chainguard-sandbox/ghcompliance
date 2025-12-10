// Package github provides a wrapper around go-github with retry logic and error handling.
package github

import "fmt"

// ErrorType represents the category of error.
type ErrorType string

const (
	// ErrorTypePermissionDenied indicates the token lacks required permissions.
	ErrorTypePermissionDenied ErrorType = "PermissionDenied"

	// ErrorTypeRateLimited indicates the API rate limit has been exceeded.
	ErrorTypeRateLimited ErrorType = "RateLimited"

	// ErrorTypeNotFound indicates the resource was not found.
	ErrorTypeNotFound ErrorType = "NotFound"

	// ErrorTypeNetworkError indicates a network-level error occurred.
	ErrorTypeNetworkError ErrorType = "NetworkError"

	// ErrorTypeServerError indicates a server-side error (5xx).
	ErrorTypeServerError ErrorType = "ServerError"

	// ErrorTypeUnknown indicates an unknown error type.
	ErrorTypeUnknown ErrorType = "Unknown"
)

// ComplianceError represents an error during compliance operations.
// It implements the error interface and supports error unwrapping.
type ComplianceError struct {
	Type       ErrorType
	Message    string
	StatusCode int
	Retryable  bool
	wrapped    error
}

// Error implements the error interface.
func (e *ComplianceError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("ghcompliance: %s (HTTP %d): %s", e.Type, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("ghcompliance: %s: %s", e.Type, e.Message)
}

// Unwrap returns the wrapped error for use with errors.Is and errors.As.
func (e *ComplianceError) Unwrap() error {
	return e.wrapped
}

// NewPermissionError creates a new permission denied error.
func NewPermissionError(message string, wrapped error) *ComplianceError {
	return &ComplianceError{
		Type:       ErrorTypePermissionDenied,
		Message:    message,
		StatusCode: 403,
		Retryable:  false,
		wrapped:    wrapped,
	}
}

// NewRateLimitError creates a new rate limit error.
func NewRateLimitError(message string, wrapped error) *ComplianceError {
	return &ComplianceError{
		Type:       ErrorTypeRateLimited,
		Message:    message,
		StatusCode: 429,
		Retryable:  true,
		wrapped:    wrapped,
	}
}

// NewNotFoundError creates a new not found error.
func NewNotFoundError(message string, wrapped error) *ComplianceError {
	return &ComplianceError{
		Type:       ErrorTypeNotFound,
		Message:    message,
		StatusCode: 404,
		Retryable:  false,
		wrapped:    wrapped,
	}
}

// NewServerError creates a new server error.
func NewServerError(message string, statusCode int, wrapped error) *ComplianceError {
	return &ComplianceError{
		Type:       ErrorTypeServerError,
		Message:    message,
		StatusCode: statusCode,
		Retryable:  true,
		wrapped:    wrapped,
	}
}

// NewNetworkError creates a new network error.
func NewNetworkError(message string, wrapped error) *ComplianceError {
	return &ComplianceError{
		Type:      ErrorTypeNetworkError,
		Message:   message,
		Retryable: true,
		wrapped:   wrapped,
	}
}
