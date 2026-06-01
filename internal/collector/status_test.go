package collector

import "testing"

func TestWorstStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []ScanStatus
		want ScanStatus
	}{
		{"empty is complete", nil, ScanStatusComplete},
		{"all complete", []ScanStatus{ScanStatusComplete, ScanStatusComplete}, ScanStatusComplete},
		{"partial beats complete", []ScanStatus{ScanStatusComplete, ScanStatusPartial}, ScanStatusPartial},
		{"failed beats partial", []ScanStatus{ScanStatusPartial, ScanStatusFailed, ScanStatusComplete}, ScanStatusFailed},
		{"empty string sorts as complete", []ScanStatus{"", ScanStatusComplete}, ScanStatusComplete},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := WorstStatus(tc.in...); got != tc.want {
				t.Errorf("WorstStatus(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestOrgScanStatus(t *testing.T) {
	t.Parallel()

	meta := func(s ScanStatus) *CollectionMetadata { return &CollectionMetadata{ScanStatus: s} }

	tests := []struct {
		name string
		scan *OrgScan
		want ScanStatus
	}{
		{
			name: "nil metadata treated as complete",
			scan: &OrgScan{OrgSettings: &OrgControls{}, Repositories: map[string]*RepoControls{"r": {}}},
			want: ScanStatusComplete,
		},
		{
			name: "repo partial dominates complete org",
			scan: &OrgScan{
				OrgSettings:  &OrgControls{CollectionMeta: meta(ScanStatusComplete)},
				Repositories: map[string]*RepoControls{"r": {CollectionMeta: meta(ScanStatusPartial)}},
			},
			want: ScanStatusPartial,
		},
		{
			name: "failed org dominates",
			scan: &OrgScan{
				OrgSettings:  &OrgControls{CollectionMeta: meta(ScanStatusFailed)},
				Repositories: map[string]*RepoControls{"r": {CollectionMeta: meta(ScanStatusComplete)}},
			},
			want: ScanStatusFailed,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := OrgScanStatus(tc.scan); got != tc.want {
				t.Errorf("OrgScanStatus() = %q, want %q", got, tc.want)
			}
		})
	}
}
