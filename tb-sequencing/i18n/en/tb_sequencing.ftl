## Alignment PDFs (tb-sequencing/src/alignment_pdf): text in the PDFs and the export summary
alnpdf-saved-in = {$name}: saved in {$folder}
alnpdf-no-folder = {$name}: no folder configured
alnpdf-exists = {$name}: already exists
alnpdf-skipped = {$name}: skipped, {$reason}
alnpdf-failed = {$name}: failed, {$reason}
alnpdf-no-known-gene = the file name names no known gene
alnpdf-cannot-read = cannot read the file
alnpdf-poor-read = poor read ({$reason})
alnpdf-no-alignment = no alignment with at least {$identity}% identity
alnpdf-cannot-create = cannot create the PDF
alnpdf-too-many-copies = more than {$max} exports of {$stem} in {$folder}
alnpdf-no-match = the read matches no reference
alnpdf-no-align = the read doesn't align to {$reference}
# Heading
alnpdf-file = File: {$file}
alnpdf-primer = Primer: {$primer}
alnpdf-primer-unnamed = Primer: not named in the file name
alnpdf-primer-binds = binds {$from} to {$to} ({$detail})
alnpdf-mismatches = { $count ->
    [0] no mismatch
    [one] 1 mismatch
   *[other] {$count} mismatches
}
alnpdf-reverse-strand = reverse strand
alnpdf-primer-far = far from the read: shown on the gene map only
alnpdf-primer-no-sequence = no sequence in primers.tsv
alnpdf-primer-no-bind = does not bind {$reference} (the reference shown)
alnpdf-amplicon = amplicon {$amplicon}: {$from} to {$to} ({$length} bp)
alnpdf-species-ncbi = Species (NCBI): {$species}
alnpdf-species-gtdb = Species (GTDB): {$species}
alnpdf-result = Result: {$verdict}
alnpdf-calls = Calls: {$calls}
alnpdf-susceptible = susceptible
alnpdf-resistant = RESISTANT
alnpdf-no-verdict = no susceptibility verdict
alnpdf-created = Created by cosmic-files on {$date}
# Gene map and reference names
alnpdf-location = Location in the gene: {$gene}, {$length} bp. Read covers {$from} to {$to} ({$covered} bp, {$identity}% identity).
alnpdf-read-label = read
alnpdf-primer-name = primer {$name}
alnpdf-primer-legend = sequencing primer (binding site shaded on the reference)
alnpdf-primer-legend-amplicon = primers of {$amplicon} (binding sites shaded on the reference)
alnpdf-shaded = Shaded bases differ from {$reference}.
alnpdf-gene-of = {$gene} of {$species}
alnpdf-h37rv-numbering = {$gene} (H37Rv numbering)
alnpdf-pnca-numbering = pncA (H37Rv, c. numbering)
alnpdf-inha-numbering = inhA, HGVS c. (fabG1 promoter negative)
alnpdf-katg-numbering = katG, HGVS c.
alnpdf-rv0678-numbering = Rv0678 (mmpR5), HGVS c.
alnpdf-atpe-numbering = atpE, HGVS c.
alnpdf-etha-numbering = ethA, HGVS c.
alnpdf-ddn-numbering = ddn (Rv3547), HGVS c.
alnpdf-embb-numbering = embB, HGVS c.
alnpdf-gyra-numbering = gyrA, HGVS c.
alnpdf-rpsl-numbering = rpsL, HGVS c.
alnpdf-tlya-numbering = tlyA, HGVS c.
alnpdf-rrdr-codons = RRDR codons {$from}-{$to}
# Verdict on the whole read
alnpdf-subject-called = Called region read
alnpdf-subject-whole = Whole read
alnpdf-subject-read = Read
alnpdf-stretch = {$from} to {$to}, {$length} bp
alnpdf-range = {$from} to {$to}
alnpdf-and = and
alnpdf-verdict-not-reached = The read doesn't reach the called region ({$stretch}).
alnpdf-verdict-identical = {$subject} ({$stretch}) identical to {$other}.
alnpdf-verdict-identical-wt = {$subject} ({$stretch}) identical to {$other}: wild type.
alnpdf-verdict-no-difference = No difference from {$other} in the read ({$stretch}), but {$unread}
alnpdf-verdict-differs = {$subject} ({$stretch}) differs from {$other} at {$differences}.
alnpdf-outside-called = Outside the called region (read {$ranges}, not judged): {$shows}
alnpdf-outside-identical = identical to {$other}.
alnpdf-outside-differs = differs from {$other} at {$differences}.
alnpdf-unread = { $count ->
    [one] 1 base unread (N).
   *[other] {$count} bases unread (N).
}
alnpdf-positions = { $count ->
    [one] 1 position
   *[other] {$count} positions
}: {$list}
alnpdf-and-more = and {$count} more
alnpdf-mixed = mixed
# Region table
alnpdf-regions-title = Regions read, differences from {$reference}
alnpdf-col-feature = Feature
alnpdf-col-positions = Positions
alnpdf-col-read-covers = Read covers
alnpdf-col-differences = Differences
alnpdf-col-unread = Unread (N)
alnpdf-col-result = Result
alnpdf-complete = {$range} (complete)
alnpdf-partly-read = {$range} (partly read)
alnpdf-status-resistance = resistance
alnpdf-status-variant = variant / check
alnpdf-status-marker = species marker
alnpdf-wild-type = wild type
alnpdf-not-read = not read
# Alignment blocks and site table
alnpdf-trace-data = Trace data
alnpdf-relevant-positions = Relevant positions
alnpdf-col-site = Site
alnpdf-col-position = Position
alnpdf-col-reference = Reference
alnpdf-col-read = Read
alnpdf-col-detail = Detail
alnpdf-outside-read = (outside read)
alnpdf-no-sites-pnca = No change at any pncA catalogue site in the stretch read (all sites listed below).
alnpdf-no-sites-defined = No resistance or signature positions are defined for this amplicon.
alnpdf-no-sites = No change found at the catalogue positions in the stretch read.
# Sites
alnpdf-erm41-t28 = T28: inducible macrolide resistance
alnpdf-erm41-susceptible = {$base}28: susceptible
alnpdf-erm41-mixed-t28 = mixed base including T
alnpdf-erm41-28-not-read = position 28 not read
alnpdf-erm41-massiliense = subsp. massiliense: erm(41) non-functional, susceptible
alnpdf-erm41-pos-28 = pos. 28
alnpdf-loss-of-function = loss of function
alnpdf-no-catalogue = no resistance catalogue for this species
alnpdf-signature = Signature {$position}: {$base}
alnpdf-sig403-t = T: subsp. chimaera
alnpdf-sig403-c = C: subsp. intracellulare
alnpdf-sig403-other = neither C nor T
alnpdf-sig403-note = M. intracellulare position 403, {$meaning}
alnpdf-sig1248-a = A: M. marinum (and other species)
alnpdf-sig1248-g = G: M. ulcerans, if the read is one of the marinum/ulcerans pair
alnpdf-sig1248-other = neither A nor G
alnpdf-sig1248-note = E. coli position 1248, {$meaning}
# pncA catalogue page
alnpdf-catalogue-title = Catalogue sites graded Assoc w R or Assoc w R - Interim: {$read} of {$total} in the stretch read, {$changed}
alnpdf-not-wild-type = { $count ->
    [0] all wild type
   *[other] {$count} not wild type
}
alnpdf-catalogue-source = Sites: WHO catalogue of mutations in the M. tuberculosis complex, 2nd edition (2023), as distributed in tbdb (github.com/jodyphelan/tbdb, mutations.csv at {$commit}) by Jody Phelan, author of TBProfiler (github.com/jodyphelan/TBProfiler), which the institute's immense pipeline (gitlab.uzh.ch/appliedmicrobiologyresearch/immense) uses. Listed: every site with an allele graded 'Assoc w R' or 'Assoc w R - Interim', the grades that give a resistant verdict (all WHO rows). Changes at other sites are in the site table.
alnpdf-grid-variant = variant
alnpdf-grid-marker = marker
alnpdf-outside-stretch = Outside the stretch read ({$count}): {$sites}
# Comparison PDF
alnpdf-comparison-legend = Upper right: number of differences. Lower left: % identity. Compared over the stretch both sequences cover; a gap counts as a difference.

## Calls, verdicts and warnings of the gene modules (preview and PDFs; the CSV stays English)
call-poor-no-basecalls = no basecalls
call-poor-no-q20 = no part of the read reaches Phred 20
call-poor-too-short = {$length} bp after quality trimming (minimum {$minimum})
call-poor-low-quality = mean quality {$quality} (minimum {$minimum})
call-poor-read-warning = POOR READ: {$reason}.
call-not-mtbc-warning = NOT THE M. TUBERCULOSIS COMPLEX: best match {$best} ({$identity} %), no complex match >= {$minimum} % - contamination? The assay is for the complex only.
call-mixed-trace-warning = MIXED TRACE: second peak at {$sites} of {$examined} positions - mixed culture, contamination or noisy read? Check the chromatogram.
call-cut-sites-warning = READ STOPPED SHORT: the read ends in front of {$sites} graded catalogue site(s) of its product, so a resistance mutation there would not have been seen - repeat the read to cover them.
call-cut-sites-note = Graded catalogue sites behind the read's end, inside its product and therefore not judged: {$sites}.
call-no-species-match = no match >= {$minimum}%
call-no-species-span = no alignment >= {$minimum} bp
call-no-species-assay = not used for identification
call-undetermined = undetermined
call-position-undetermined = Position {$position} undetermined
call-erm41-position-mixed-t = Position 28 mixed, includes T
call-rrl-position-wt = A2058/A2059 wildtype
call-rrl-position-mutation = Mutation 2058/2059
call-rrl-position-undetermined = 2058/2059 undetermined
call-rrl-position-mixed = Mutation 2058/2059 (mixed basecall)
call-in-primer = {$labels}: in primer, not testable
call-lof = {$label}: loss of function
call-other-in-codon = other change in the codon, not {$label}
call-catalogue = catalogue {$name}
call-promoter-indel = promoter indel (not assessed)
call-inframe-indel = in-frame indel (not assessed)
call-inframe-rrdr-indel = in-frame RRDR indel
call-frameshift = frameshift (check read)
call-frameshift-no-trace = frameshift not supported by the trace (check read)
call-indel-no-trace = catalogue {$name} not supported by the trace (check read)
call-lof-frameshift = loss of function: frameshift
call-lof-stop-gained = loss of function: premature stop
call-lof-start-lost = loss of function: start codon lost
call-alternative-start = alternative start codon {$codon}
call-unresolved-codon = unresolved codon (check read)
call-unresolved-base = unresolved base, check read
call-stop-codon = stop codon (check read)
call-premature-stop = premature stop (check read)
call-mixed = mixed
call-mixed-bases = mixed {$bases}
call-mixed-untested = mixed, untested
call-untested = untested
call-mutation-untested = mutation, untested
call-rrdr-rule = RRDR rule
call-interim = {$drug} (interim)
call-uncertain = uncertain significance
call-protocol = protocol {$protocol}
call-double-half = part of a double mutation in protocol {$protocol}
call-double-mutation = protocol {$protocol}, double mutation
call-not-validated = [catalogue not validated for this species]
call-rif-no-align = Read does not align to the M. tuberculosis rpoB gene.
call-rif-susceptible = RRDR (codons 426-452) wild type. Predicted rifampicin susceptible.
call-rif-resistant = Predicted rifampicin resistance.
call-rif-check-read = No rifampicin verdict: a stop codon or frameshift was found; check the read.
call-rif-rrdr-not-covered = No rifampicin verdict: the RRDR (codons 426-452) is not covered by this read.
call-rif-codons-not-read = { $count ->
    [one] No rifampicin verdict: RRDR codon {$codons} is not read (not covered, deleted or unclear base).
   *[other] No rifampicin verdict: RRDR codons {$codons} are not read (not covered, deleted or unclear base).
}
call-rif-ungraded = No rifampicin verdict: a change found is not graded as resistance by the WHO catalogue.
call-rrs-mtb-no-align = Read does not align to M. tuberculosis rrs; resistance not assessed.
call-rrl-mtb-no-align = Read does not align to M. tuberculosis rrl; resistance not assessed.
call-predicted-resistance = Predicted {$drugs} resistance.
call-lzd-resistant = Predicted linezolid resistance: {$findings}.
call-not-read = {$sites} not read (not covered, deleted or unclear base); resistance not assessed.
call-no-resistance-at = No resistance mutation found at {$sites}. No susceptibility verdict.
call-no-catalogued-resistance-at = No catalogued resistance mutation at {$sites}; other variants: {$others}. No susceptibility verdict.
call-cds-resistant = Predicted {$drugs} resistance: {$findings}.
call-cds-wild-type = {$gene}: every site the WHO catalogue grades was read as wild type (graded for {$drugs}). Says nothing about genes this assay did not read.
call-cds-wild-type-note = all graded {$gene} sites wild type
call-cds-no-resistance = No catalogued resistance mutation in the stretch read ({$read} of {$listed} catalogue sites). No susceptibility verdict.
call-cds-no-sites = Read covers no catalogued site of this gene; resistance not assessed.
call-inha-no-sites = Read covers no catalogued inhA site (gene or fabG1 promoter); resistance not assessed.
call-katg-no-sites = Read covers no catalogued katG site; resistance not assessed.
call-rv0678-no-sites = Read covers no catalogued Rv0678 site; resistance not assessed.
call-atpe-no-sites = Read covers no catalogued atpE site; resistance not assessed.
call-etha-no-sites = Read covers no catalogued ethA site; resistance not assessed.
call-ddn-no-sites = Read covers no catalogued ddn site; resistance not assessed.
call-embb-no-sites = Read covers no catalogued embB site; resistance not assessed.
call-gyra-no-sites = Read covers no catalogued gyrA site; resistance not assessed.
call-rpsl-no-sites = Read covers no catalogued rpsL site; resistance not assessed.
call-tlya-no-sites = Read covers no catalogued tlyA site; resistance not assessed.
call-no-resistance-listed = No resistance mutation found at the listed positions. No susceptibility verdict.
call-no-catalogued-resistance-listed = No catalogued resistance mutation at the listed positions; other variants: {$others}. No susceptibility verdict.
call-warning-mixed = WARNING mixed read: resistance rests on a mixed basecall that also contains a susceptible allele ({$sites}). Check the chromatogram.
call-warning-erm41-mixed = WARNING mixed read: erm(41) position 28 is a mixed basecall that includes T (inducible resistance). Check the chromatogram.
call-warning-hidden-peak = WARNING possible mixed read: second peak {$base} at E. coli {$ecoli} on the forward strand ({$second} vs called A {$called}) is not in the basecall. Do not rely on S. Check the chromatogram.

## Summary PDF report and the phone text of new Microsynth files
report-title = AB1 Susceptibility Report
report-title-new-files = AB1 Report - new Microsynth files
report-heading = {$title}  -  {$date}  ({ $count ->
    [one] {$count} record
   *[other] {$count} records
})
report-col-file = Filename
report-col-gene = Gene
report-col-species-ncbi = Species (NCBI)
report-col-species-gtdb = Species (GTDB)
report-col-susceptible = Susceptible
report-col-calls = Calls
report-no-new-files = No new file has a known gene with a hit >= {$identity} % identity.

## Sample summary (tb-sequencing/src/sample_summary.rs): the PDF; the CSV stays English
summary-title = AB1 Sample Identification
summary-heading = {$title}  -  {$date}  ({ $count ->
    [one] {$count} sample
   *[other] {$count} samples
})
summary-col-sample = Sample
summary-col-status = Status
summary-col-identification = Identification
summary-col-units = Cultures / direct detection
summary-col-flags = Flags / next steps
summary-status-identified = identified
summary-status-discordant = discordant
summary-status-contaminated = contaminated
summary-status-no-call = no call
summary-level-subspecies = subspecies
summary-level-species = species
summary-level-complex = complex
summary-level-genus = genus
summary-level-several-genera = several genera
summary-unit-culture = culture
summary-unit-direct = direct detection
summary-unit = {$unit} ({$genes}): {$call}
summary-unit-discordant = discordant
summary-unit-no-call = no call
summary-reads-without-call = {$without} of {$reads} reads without a call
summary-next-step = next: {$step}
summary-flag-reads-disagree = {$unit}: {$gene} reads disagree ({$reads})
summary-flag-culture-reads-disagree = {$unit}: {$gene} reads disagree ({$reads}) - mixed culture, several cultures or contamination?
summary-flag-genes-disagree = {$unit}: {$genes} ({$call}) and {$gene} ({$other}) disagree
summary-flag-subspecies-disagree = {$unit}: {$genes} ({$call}) and {$gene} ({$other}) disagree on the subspecies; reported at species level
summary-note-16s-alone = {$unit}: 16S alone named {$call}; the refining gene names the species within its group
summary-flag-not-mycobacterial = {$file}: {$call} is not mycobacterial, possibly a contaminant
summary-note-direct-only = direct detection only: no culture read with a call
summary-flag-direct-differs = direct detection ({$direct}) differs from the culture ({$culture})
summary-flag-control-strain = {$call} is the Genus+ control strain of the LightCycler run: rule out a contamination with the control
summary-flag-mtbc-contamination = {$file}: {$call} in a culture for MTBC resistance testing ({$drugs}): contamination
summary-flag-not-mtbc = {$file}: MTBC resistance assay, but best match {$best} ({$identity} %), not the M. tuberculosis complex - contamination?
summary-flag-sources-differ = {$file}: NCBI ({$ncbi}) and GTDB ({$gtdb}) share no taxon - check the alignments
summary-flag-mixed-trace = {$file}: second peak at {$sites} positions of the trace - mixed culture or contamination?
summary-flag-cut-sites = {$file}: read ends in front of {$sites} graded catalogue site(s) of its product - a resistance mutation there would not have been seen
summary-step-rpob = rpoB sequencing
summary-step-erm41 = erm(41) sequencing (with rpoB)
summary-step-hsp65 = hsp65 sequencing + photochromogenicity
summary-step-rrs3end = 16S 3' end sequencing + photochromogenicity
summary-step-mtbc = differentiation (GenoType MTBC)
