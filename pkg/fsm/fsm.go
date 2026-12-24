package fsm

import (
	"errors"
	"os"
	"os/signal"
	"slices"
)

type State int
type StateFunc func() (State, error)

const (
	UnknownState State = -255
	WaitState    State = -254
	CloseState   State = -253
)

var (
	ErrUnrecognizedState = errors.New("unrecognized state")
)

type FSM struct {
	ch         chan transition
	funcs      map[State]StateFunc
	initState  State
	closeState State
}

func NewFSM(funcs map[State]StateFunc, initState, closeState State) *FSM {
	return &FSM{
		ch:         make(chan transition),
		funcs:      funcs,
		initState:  initState,
		closeState: closeState,
	}
}

func (f *FSM) SignalHandling(signals ...os.Signal) {
	signalCh := make(chan os.Signal)
	signal.Notify(signalCh, signals...)

	go func() {
		for sig := range signalCh {
			if slices.Contains(signals, sig) {
				f.Shutdown()
				return
			}
		}
	}()
}

// Loop runs the functions of the states until the shutdown is finished.
// It returns the error which caused the shutdown, or nil if the shutdown was requested by Shutdown.
func (f *FSM) Loop() error {
	go func() {
		f.nextState(f.initState, false)
	}()

	var loopErr error
	closing := false
	for {
		t, open := <-f.ch
		if !open {
			return loopErr
		}
		// The function started before the shutdown can return after the shutdown has begun.
		if closing && !t.closing {
			continue
		}
		if t.state == f.closeState {
			closing = true
		}
		if loopErr == nil {
			loopErr = t.err
		}

		var fn StateFunc
		if v, ok := f.funcs[t.state]; ok {
			fn = v
		} else {
			return ErrUnrecognizedState
		}

		go func(closing bool) {
			if nxt, err := fn(); err != nil {
				f.ch <- transition{state: f.closeState, closing: closing, err: err}
			} else if nxt == CloseState {
				close(f.ch)
			} else if nxt == UnknownState {
				f.nextState(f.closeState, closing)
			} else if nxt > 0 {
				f.nextState(nxt, closing)
			}
		}(closing)
	}
}

// Shutdown moves FSM to closeState. It does nothing if the shutdown has already begun.
func (f *FSM) Shutdown() {
	f.nextState(f.closeState, false)
}

// ShutdownWithError is Shutdown for the failure outside the functions of the states. Loop returns err after the shutdown.
// It does nothing if the shutdown has already begun.
func (f *FSM) ShutdownWithError(err error) {
	f.ch <- transition{state: f.closeState, err: err}
}

func (f *FSM) nextState(s State, closing bool) {
	f.ch <- transition{state: s, closing: closing}
}

type transition struct {
	state State
	// closing is true if the function started after the shutdown has begun requests the transition.
	closing bool
	// err is the cause of the transition to closeState.
	err error
}
