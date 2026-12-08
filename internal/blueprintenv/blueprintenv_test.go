package blueprintenv

import "testing"

func TestInterpolate(t *testing.T) {
	t.Setenv("BLUEPRINTENV_TEST_HOST", "web.example.com")

	cases := map[string]string{
		"{{env.BLUEPRINTENV_TEST_HOST}}":            "web.example.com",
		"https://{{ env.BLUEPRINTENV_TEST_HOST }}/": "https://web.example.com/",
		"x{{env.BLUEPRINTENV_TEST_UNSET}}y":         "xy",
		"{{other.thing}}":                           "{{other.thing}}",
		"no placeholders":                           "no placeholders",
	}
	for in, want := range cases {
		if got := Interpolate(in); got != want {
			t.Errorf("Interpolate(%q) = %q, want %q", in, got, want)
		}
	}
}
