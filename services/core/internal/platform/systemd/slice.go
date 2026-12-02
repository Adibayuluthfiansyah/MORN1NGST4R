package systemd

// Slice identifies one incarnation of an attempt-owned slice. InvocationID
// comes from the anchor service and detects replacement across calls.
type Slice struct {
	Name         string
	Cgroup       string
	InvocationID string
}
