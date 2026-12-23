package fsm

import (
	"errors"
	"fmt"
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

func (f *FSM) Loop() error {
	go func() {
		f.nextState(f.initState, false)
	}()

	closing := false
	for {
		t, open := <-f.ch
		if !open {
			return nil
		}
		// The function started before the shutdown can return after the shutdown has begun.
		if closing && !t.closing {
			continue
		}
		if t.state == f.closeState {
			closing = true
		}

		var fn StateFunc
		if v, ok := f.funcs[t.state]; ok {
			fn = v
		} else {
			return ErrUnrecognizedState
		}

		go func(closing bool) {
			if nxt, err := fn(); err != nil {
				fmt.Fprintf(os.Stderr, "%+v\n", err)
				f.nextState(f.closeState, closing)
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

func (f *FSM) nextState(s State, closing bool) {
	f.ch <- transition{state: s, closing: closing}
}

type transition struct {
	state State
	// closing is true if the function started after the shutdown has begun requests the transition.
	closing bool
}
