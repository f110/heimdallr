package btesting

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJUnit(t *testing.T) {
	in := &JUnitTestSuites{
		Tests: 1,
		TestSuites: []JUnitTestSuite{
			{
				Tests: 1,
				Properties: []JUnitProperty{
					{Name: "foo", Value: "bar"},
				},
				TestCases: []JUnitTestCase{
					{
						Stdout: &JUnitStdout{
							Text: "This is stdout",
						},
						Stderr: &JUnitStderr{
							Text: "This is stderr",
						},
					},
				},
			},
		},
	}
	out, err := os.ReadFile("./testdata/junit.xml")
	require.NoError(t, err)

	buf, err := xml.MarshalIndent(in, "", "  ")
	require.NoError(t, err)
	assert.Equal(t, string(out), string(buf))
}

func TestTracker(t *testing.T) {
	stubT := &testing.T{}
	f := New(stubT, "", false)
	f.Describe("About Foo", func(s *Scenario) {
		s.Context("Bar", func(s *Scenario) {
			s.It("Baz", func(_ context.Context, m *Matcher) {
				time.Sleep(1 * time.Second)
				m.True(true)
			})
		})

		s.Context("Spam", func(s *Scenario) {
			s.It("Ham", func(_ context.Context, m *Matcher) {
				time.Sleep(1 * time.Second)
				m.True(true)
			})

			s.It("Eggs", func(_ context.Context, m *Matcher) {
				m.True(false)
			})
		})
	})
	f.Describe("About FooBar", func(s *Scenario) {
		s.Context("Bar", func(s *Scenario) {
			s.It("Baz", func(_ context.Context, m *Matcher) {
				m.True(true)
			})
		})
	})
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		f.Execute("")
	}()

	<-doneCh

	junitTestSuites := NewJUnitTestSuites(f.tracker)
	buf, err := xml.MarshalIndent(junitTestSuites, "", "  ")
	require.NoError(t, err)
	t.Log(string(buf))
}

func TestTracker_Parallel(t *testing.T) {
	junitFile := filepath.Join(t.TempDir(), "junit.xml")
	names := []string{"a", "b", "c", "d"}
	t.Run("group", func(t *testing.T) {
		for _, name := range names {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := New(t, junitFile, false)
				b.Describe(name, func(s *Scenario) {
					s.It("ok", func(_ context.Context, m *Matcher) { m.True(true) })
				})
				b.Execute("")
			})
		}
	})

	buf, err := os.ReadFile(junitFile)
	require.NoError(t, err)
	var got JUnitTestSuites
	require.NoError(t, xml.Unmarshal(buf, &got))
	var suiteNames []string
	for _, v := range got.TestSuites {
		suiteNames = append(suiteNames, v.Name)
	}
	assert.Subset(t, suiteNames, names)
}
