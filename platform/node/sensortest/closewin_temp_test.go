package sensortest

import (
	"fmt"
	"testing"
)

// d5-closewin: temporary. Runs TestCloseWithStuckSensorResume eight more
// times so that one CI run gives several samples of Close's phases.
// Removed before merge.
func TestD5CloseWinRepeat(t *testing.T) {
	for i := range 8 {
		t.Run(fmt.Sprint(i), TestCloseWithStuckSensorResume)
	}
}
