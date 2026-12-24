package pgaudit_test

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func TestParsePostgresMajorDelegates(t *testing.T) {
	if got := pgaudit.ParsePostgresMajor("PostgreSQL 18.1"); got != 18 {
		t.Fatalf("ParsePostgresMajor()=%d want 18", got)
	}
}

func TestOfficialSupportForMajor(t *testing.T) {
	tests := []struct {
		major     int
		allowPG19 bool
		want      pgaudit.OfficialSupportTier
	}{
		{13, false, pgaudit.OfficialSupportUnsupported},
		{14, false, pgaudit.OfficialSupportOfficiallySupported},
		{18, false, pgaudit.OfficialSupportOfficiallySupported},
		{19, false, pgaudit.OfficialSupportExperimental},
		{19, true, pgaudit.OfficialSupportExperimental},
		{20, false, pgaudit.OfficialSupportUnsupported},
	}
	for _, tt := range tests {
		if got := pgaudit.OfficialSupportForMajor(tt.major, tt.allowPG19); got != tt.want {
			t.Fatalf("OfficialSupportForMajor(%d,%v)=%q want %q", tt.major, tt.allowPG19, got, tt.want)
		}
	}
}

func TestKloudDBValidationForMajor(t *testing.T) {
	t.Cleanup(pgaudit.ResetKloudDBValidated)

	if got := pgaudit.KloudDBValidationForMajor(18, false); got != pgaudit.KloudDBValidationNotValidated {
		t.Fatalf("default PG18=%q want not_validated", got)
	}

	pgaudit.MarkKloudDBValidated(18)
	if got := pgaudit.KloudDBValidationForMajor(18, false); got != pgaudit.KloudDBValidationValidated {
		t.Fatalf("after MarkKloudDBValidated PG18=%q want validated", got)
	}

	if got := pgaudit.KloudDBValidationForMajor(13, false); got != pgaudit.KloudDBValidationUnsupported {
		t.Fatalf("PG13=%q want unsupported", got)
	}
	if got := pgaudit.KloudDBValidationForMajor(19, true); got != pgaudit.KloudDBValidationExperimental {
		t.Fatalf("PG19=%q want experimental", got)
	}
}

func TestNormalizePgAuditExtVersion(t *testing.T) {
	if got := pgaudit.NormalizePgAuditExtVersion("  18.0  "); got != "18.0" {
		t.Fatalf("NormalizePgAuditExtVersion()=%q want 18.0", got)
	}
}

func TestResetKloudDBValidated(t *testing.T) {
	pgaudit.MarkKloudDBValidated(16)
	pgaudit.ResetKloudDBValidated()
	if got := pgaudit.KloudDBValidationForMajor(16, false); got != pgaudit.KloudDBValidationNotValidated {
		t.Fatalf("after reset PG16=%q want not_validated", got)
	}
}
