package metrics

import (
	"context"
	"testing"
)

// BenchmarkSample is the cost of one sample on this machine without the GPU source (nvidia-smi
// and ioreg are measured on their own): CPU, memory, swap, cache, load, network and disks.
func BenchmarkSample(b *testing.B) {
	s := NewSampler()
	s.gpu = &fakeGPU{}
	ctx := context.Background()
	for b.Loop() {
		s.Sample(ctx)
	}
}
