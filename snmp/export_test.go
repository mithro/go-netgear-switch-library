package snmp

import "time"

// SetAccessTimes makes the steps of a change of the communities give up sooner.
func (w *Writer) SetAccessTimes(timeout, pause time.Duration) {
	w.accessTimeout, w.accessPause = timeout, pause
}
