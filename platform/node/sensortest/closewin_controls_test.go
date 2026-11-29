package sensortest

import (
	"testing"

	"otsec.local/otsec/platform/node"
)

// d5-closewin: temporary. Runs TestCloseWithStuckSensorResume under each
// of the six control mutants of closeSensorStores (D6's 7254780650 on
// #824, condition 4). Every subtest is expected to fail. Removed before
// merge.
func TestD5CloseWinControls(t *testing.T) {
	names := []string{"", "(i) no timer", "(ii) timer 2 s late", "(iii) timer at half", "(iv) alarm removed",
		"(v) manager waited for inline after the alarm", "(vi) a second SensorStopTimeout wait after the alarm"}
	for i := 1; i <= 6; i++ {
		node.CloseWinMutant = i
		t.Run(names[i], TestCloseWithStuckSensorResume)
	}
	node.CloseWinMutant = 0
}
