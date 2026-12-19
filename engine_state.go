package myssh

import (
    "context"
    "sync/atomic"
)

// EngineState is an immutable lifecycle snapshot. Generation increases for every
// accepted Start; stale goroutines must not publish or clear resources owned by
// a newer generation.
type EngineState struct {
    Generation uint64
    Running    bool
}

type engineGenerationKey struct{}

var (
    nextEngineGeneration atomic.Uint64
    currentEngineState   atomic.Pointer[EngineState]
)

func beginEngineGeneration() (uint64, context.Context) {
    generation := nextEngineGeneration.Add(1)
    currentEngineState.Store(&EngineState{Generation: generation, Running: true})
    ctx := context.WithValue(context.Background(), engineGenerationKey{}, generation)
    return generation, ctx
}

func engineGenerationFromContext(ctx context.Context) uint64 {
    if ctx == nil {
        return 0
    }
    generation, _ := ctx.Value(engineGenerationKey{}).(uint64)
    return generation
}

func currentEngineGeneration() uint64 {
    state := currentEngineState.Load()
    if state == nil {
        return 0
    }
    return state.Generation
}

func engineGenerationRunning(generation uint64) bool {
    state := currentEngineState.Load()
    return state != nil && state.Generation == generation && state.Running
}

func markEngineGenerationStopped(generation uint64) bool {
    for {
        state := currentEngineState.Load()
        if state == nil || state.Generation != generation || !state.Running {
            return false
        }
        stopped := &EngineState{Generation: generation, Running: false}
        if currentEngineState.CompareAndSwap(state, stopped) {
            return true
        }
    }
}
