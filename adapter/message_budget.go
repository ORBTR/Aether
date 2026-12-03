/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package adapter

import "github.com/ORBTR/aether"

// MaxAppMessageBudget returns the largest fully-encoded application message, in
// bytes, that fits one Aether frame of the given transport class without
// fragmentation. It reads the class frame size from aether.DefaultsForClass and
// subtracts the per-frame overhead through MSSToMaxPayload, which is the sole
// owner of the full-frame-header + AEAD-tag figure, so that overhead is not
// duplicated here. A caller that keeps every encoded message at or below the
// budget for the class it actually rides never reaches SplitMessage, leaving
// fragmentation as anomaly-only defence.
//
// An unrecognised class has no budget: the error is DefaultsForClass's
// aether.ErrUnknownTransportClass, since any budget given for it could exceed
// the frame of the path the message actually rides.
func MaxAppMessageBudget(class aether.TransportClass) (int, error) {
	defaults, err := aether.DefaultsForClass(class)
	if err != nil {
		return 0, err
	}
	return MSSToMaxPayload(defaults.MaxFrameSize), nil
}
