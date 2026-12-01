//go:build !linux && !darwin

package doctor

func networkFSType(string) string { return "" }
