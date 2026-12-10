// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package tokens

import (
	"go.microcore.dev/runtime/errors"
)

// ErrInvalidID indicates that a ID is invalid.
var ErrInvalidID = errors.New(
	errors.ErrValidation,
	"invalid id",
	"INVALID_ID",
)
