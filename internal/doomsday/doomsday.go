// Package doomsday turns a finished scan into a labeled estimate of when
// recorded traffic might become readable.
//
// The year range is not a measurement of the site. It is the span described
// in the sources below. The numbers are copied from those documents and are
// not fitted, rounded, or extended.
package doomsday

// Sources, read on 30 Nov 2026:
//
// Global Risk Institute, Quantum Threat Timeline Report 2025, written by
// evolutionQ (copyright 2026). Survey of 26 experts. The question was the
// likelihood that a quantum computer able to factor a 2048-bit number in
// under 24 hours is built within 5, 10, 15, 20, and 30 years.
//   - Pessimistic reading of the likelihood bins: about 28% within 10 years,
//     about 51% at the 15-year mark, about 69% at 20 years.
//   - Optimistic reading: about 49% within a decade, about 15% within 5 years.
//   - The report says a cryptographically relevant quantum computer by 2035
//     is now a widespread view.
//
// 2035 is the calendar year the report names. 2040 is the report year (2025)
// plus the 15-year mark, where that pessimistic average reaches about 51%.
// The report does not print the calendar year 2040. The addition is done
// here so the page can show a range, and the page says so.
//
// NIST IR 8547 (October 2026), Transition to Post-Quantum Cryptography
// Standards. Table 4: finite-field DH and MQV, elliptic-curve DH and MQV,
// and RSA key establishment at 112 bits of classical strength or more are
// deprecated after 2030 and disallowed after 2035. These are standards
// deadlines, not a date when a recording becomes readable.
//
// NSA, Commercial National Security Algorithm Suite 2.0 FAQ, document header
// "October 2026 Ver. 2.2" (the file is still served from the September 2022
// URL). For national security systems: CNSA 2.0 is required in new
// acquisitions on 1 January 2027; equipment that cannot support it is phased
// out by 31 December 2030, which is also when NSA says it expects encryption
// to be broadly quantum-resistant by default; CNSA 2.0 is mandated by
// 31 December 2031. Policy dates, not a forecast for this hostname.
const (
	WindowStart = 2035
	WindowEnd   = 2040

	GRIReportURL = "https://globalriskinstitute.org/mp-files/pdf-quantum-threat-timeline-report-2025.pdf/"
	NISTIRURL    = "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf"
	NSACNSAURL   = "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF"
)

// Link is a source citation.
type Link struct {
	Label string
	URL   string
}

// Clock is the block drawn on a result page.
type Clock struct {
	Protected bool
	Headline  string
	Detail    string
	Note      string
	How       string
	Links     []Link
}

// For builds the clock from a finished verdict.
// group and sig are display strings from the scan. They are quoted, not interpreted.
func For(quantumSafe bool, group, sig string) Clock {
	if group == "" {
		group = "the group the handshake selected"
	}
	if sig == "" {
		sig = "a classical algorithm"
	}
	links := []Link{
		{Label: "Global Risk Institute, Quantum Threat Timeline Report 2025", URL: GRIReportURL},
		{Label: "NIST IR 8547 (October 2026)", URL: NISTIRURL},
		{Label: "NSA CNSA 2.0 FAQ, October 2026, version 2.2", URL: NSACNSAURL},
	}
	if quantumSafe {
		return Clock{
			Protected: true,
			Headline:  "Protected against harvest-now-decrypt-later for key exchange.",
			Detail:    "The browser-like handshake negotiated " + group + ". A recording of that handshake does not hand a future quantum computer the session key. The certificate signature is still " + sig + ". This is the key exchange on one edge, not a full audit.",
			Note:      "Estimate does not apply: this connection already used a hybrid post-quantum key exchange.",
			Links:     links[:1],
		}
	}
	return Clock{
		Headline: "Traffic recorded today could be decrypted later, around 2035–2040, if a large enough quantum computer is built.",
		Detail:   "Estimate, not a fact. The range is from a 2025 expert survey about breaking RSA-2048, not from a test of this server. This connection used " + group + ".",
		Note:     "Estimate, not a fact.",
		How: "The Global Risk Institute's Quantum Threat Timeline Report 2025 (written by evolutionQ, 26 experts) asked how likely it is that a quantum computer able to factor RSA-2048 in under 24 hours gets built. A pessimistic reading of their likelihood bins averages about 28% within 10 years and about 51% at the 15-year mark. An optimistic reading averages about 49% within a decade. The report also says a cryptographically relevant quantum computer by 2035 is now a widespread view. The page shows 2035–2040 because 2035 is the year the report names and 2040 is 15 years after the report year, 2025. The report itself does not print the year 2040. " +
			"This site's key exchange was " + group + ", which is not the RSA-2048 question in the survey. A separate year for that curve is not invented here. " +
			"Compliance deadlines are a different thing. NIST IR 8547 (October 2026) says quantum-vulnerable key establishment, including elliptic-curve Diffie-Hellman, is deprecated after 2030 and disallowed after 2035. NSA's CNSA 2.0 FAQ (October 2026, version 2.2) says national-security systems should drop equipment that cannot do CNSA 2.0 by 31 December 2030, and that CNSA 2.0 is mandated for those systems by 31 December 2031. Those are policy dates. They are not the day a recording of this site becomes readable.",
		Links: links,
	}
}
