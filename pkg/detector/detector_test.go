package detector

import (
	"testing"
)

func TestDetectReflection(t *testing.T) {
	detector := New()

	tests := []struct {
		name       string
		body       string
		fuzzValues []string
		want       bool
		wantValue  string
	}{
		{
			name:       "No reflection",
			body:       "<html><body>No reflection here</body></html>",
			fuzzValues: []string{"<b/voorivexinjected", "\"voorivexinjected\""},
			want:       false,
			wantValue:  "",
		},
		{
			name:       "Simple reflection",
			body:       "<html><body>Has <b/voorivexinjected reflection</body></html>",
			fuzzValues: []string{"<b/voorivexinjected", "\"voorivexinjected\""},
			want:       true,
			wantValue:  "<b/voorivexinjected",
		},
		{
			name:       "Double quote reflection",
			body:       "<html><body>Has \"voorivexinjected\" reflection</body></html>",
			fuzzValues: []string{"<b/voorivexinjected", "\"voorivexinjected\""},
			want:       true,
			wantValue:  "\"voorivexinjected\"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, gotValue := detector.DetectReflection(tt.body, tt.fuzzValues)
			if got != tt.want {
				t.Errorf("DetectReflection() got = %v, want %v", got, tt.want)
			}
			if gotValue != tt.wantValue {
				t.Errorf("DetectReflection() gotValue = %v, want %v", gotValue, tt.wantValue)
			}
		})
	}
}

func TestAnalyzeReflection(t *testing.T) {
	detector := New()

	tests := []struct {
		name       string
		body       string
		fuzzValue  string
		wantType   string
		wantDanger bool
	}{
		{
			name:       "Body reflection (safe)",
			body:       "<html><body>Plain voorivexinjected reflection</body></html>",
			fuzzValue:  "voorivexinjected",
			wantType:   "body",
			wantDanger: false,
		},
		{
			name:       "JavaScript reflection (dangerous)",
			body:       "<html><script>var test = 'voorivexinjected';</script></html>",
			fuzzValue:  "voorivexinjected",
			wantType:   "javascript",
			wantDanger: true,
		},
		{
			name:       "HTML attribute reflection (dangerous)",
			body:       "<html><body><a href=\"voorivexinjected\">Link</a></body></html>",
			fuzzValue:  "voorivexinjected",
			wantType:   "html_attribute",
			wantDanger: true,
		},
		{
			name:       "HTML tag injection (dangerous)",
			body:       "<html><body><b>voorivexinjected</b></body></html>",
			fuzzValue:  "<b/voorivexinjected",
			wantType:   "html_tag",
			wantDanger: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			context := detector.AnalyzeReflection(tt.body, tt.fuzzValue)
			if context.Type != tt.wantType {
				t.Errorf("AnalyzeReflection() type = %v, want %v", context.Type, tt.wantType)
			}
			if context.IsDangerous != tt.wantDanger {
				t.Errorf("AnalyzeReflection() isDangerous = %v, want %v", context.IsDangerous, tt.wantDanger)
			}
		})
	}
}
