package fsm

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFSM_Shutdown(t *testing.T) {
	const (
		stateInit State = iota
		stateRun
		stateShutdown
		stateWaitShutdown
	)

	started := make(chan struct{})
	shutdown := make(chan struct{})
	initReturned := make(chan struct{})
	var runCount, shutdownCount atomic.Int32
	f := NewFSM(
		map[State]StateFunc{
			stateInit: func() (State, error) {
				close(started)
				<-shutdown
				defer close(initReturned)
				return stateRun, nil
			},
			stateRun: func() (State, error) {
				runCount.Add(1)
				return WaitState, nil
			},
			stateShutdown: func() (State, error) {
				if shutdownCount.Add(1) == 1 {
					close(shutdown)
				}
				<-initReturned
				time.Sleep(100 * time.Millisecond)
				return stateWaitShutdown, nil
			},
			stateWaitShutdown: func() (State, error) {
				return CloseState, nil
			},
		},
		stateInit,
		stateShutdown,
	)

	loopErr := make(chan error, 1)
	go func() {
		loopErr <- f.Loop()
	}()
	<-started
	f.Shutdown()
	f.Shutdown()

	select {
	case err := <-loopErr:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.Fail(t, "Loop is not finished")
	}
	assert.Equal(t, int32(0), runCount.Load(), "FSM should not go back to the state before the shutdown")
	assert.Equal(t, int32(1), shutdownCount.Load(), "The shutdown should be done only once")
}

func TestFSM_LoopError(t *testing.T) {
	const (
		stateInit State = iota
		stateShutdown
	)
	errInit := errors.New("init")
	errServer := errors.New("server")

	t.Run("StateFuncReturnsError", func(t *testing.T) {
		var shutdownCount atomic.Int32
		f := NewFSM(
			map[State]StateFunc{
				stateInit: func() (State, error) { return UnknownState, errInit },
				stateShutdown: func() (State, error) {
					shutdownCount.Add(1)
					return CloseState, nil
				},
			},
			stateInit,
			stateShutdown,
		)

		require.ErrorIs(t, waitLoop(t, f), errInit)
		assert.Equal(t, int32(1), shutdownCount.Load())
	})

	t.Run("ShutdownWithError", func(t *testing.T) {
		var f *FSM
		f = NewFSM(
			map[State]StateFunc{
				stateInit: func() (State, error) {
					f.ShutdownWithError(errServer)
					return UnknownState, errInit
				},
				stateShutdown: func() (State, error) {
					time.Sleep(100 * time.Millisecond)
					return CloseState, nil
				},
			},
			stateInit,
			stateShutdown,
		)

		require.ErrorIs(t, waitLoop(t, f), errServer, "Loop should return the error which caused the shutdown")
	})

	t.Run("ErrorAfterShutdown", func(t *testing.T) {
		var f *FSM
		f = NewFSM(
			map[State]StateFunc{
				stateInit: func() (State, error) {
					f.Shutdown()
					return UnknownState, errInit
				},
				stateShutdown: func() (State, error) {
					time.Sleep(100 * time.Millisecond)
					return CloseState, nil
				},
			},
			stateInit,
			stateShutdown,
		)

		require.NoError(t, waitLoop(t, f), "The error caused by the requested shutdown should be ignored")
	})
}

func waitLoop(t *testing.T, f *FSM) error {
	t.Helper()

	loopErr := make(chan error, 1)
	go func() {
		loopErr <- f.Loop()
	}()
	select {
	case err := <-loopErr:
		return err
	case <-time.After(5 * time.Second):
		require.Fail(t, "Loop is not finished")
		return nil
	}
}
