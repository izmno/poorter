// Package placeholder gives build, test and lint a target before feature
// packages exist.
package placeholder

// Ready reports that the placeholder package is present.
func Ready() bool {
	return true
}
