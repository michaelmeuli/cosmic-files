## Alignment-PDFs (tb-sequencing/src/alignment_pdf): Text in den PDFs und in der Export-Zusammenfassung
alnpdf-saved-in = {$name}: gespeichert in {$folder}
alnpdf-no-folder = {$name}: kein Ordner konfiguriert
alnpdf-exists = {$name}: existiert bereits
alnpdf-skipped = {$name}: übersprungen, {$reason}
alnpdf-failed = {$name}: fehlgeschlagen, {$reason}
alnpdf-no-known-gene = der Dateiname nennt kein bekanntes Gen
alnpdf-cannot-read = die Datei kann nicht gelesen werden
alnpdf-poor-read = schlechter Read ({$reason})
alnpdf-no-alignment = kein Alignment mit mindestens {$identity} % Identität
alnpdf-cannot-create = das PDF kann nicht erstellt werden
alnpdf-too-many-copies = mehr als {$max} Exporte von {$stem} in {$folder}
alnpdf-no-match = der Read passt zu keiner Referenz
alnpdf-no-align = der Read lässt sich nicht auf {$reference} alignieren
# Kopf
alnpdf-file = Datei: {$file}
alnpdf-primer = Primer: {$primer}
alnpdf-primer-unnamed = Primer: im Dateinamen nicht genannt
alnpdf-primer-binds = bindet {$from} bis {$to} ({$detail})
alnpdf-mismatches = { $count ->
    [0] keine Fehlpaarung
    [one] 1 Fehlpaarung
   *[other] {$count} Fehlpaarungen
}
alnpdf-reverse-strand = Gegenstrang
alnpdf-primer-far = weit vom Read entfernt: nur auf der Genkarte gezeigt
alnpdf-primer-no-sequence = keine Sequenz in primers.tsv
alnpdf-primer-no-bind = bindet nicht an {$reference} (die gezeigte Referenz)
alnpdf-amplicon = Amplikon {$amplicon}: {$from} bis {$to} ({$length} bp)
alnpdf-species-ncbi = Spezies (NCBI): {$species}
alnpdf-species-gtdb = Spezies (GTDB): {$species}
alnpdf-result = Resultat: {$verdict}
alnpdf-calls = Befunde: {$calls}
alnpdf-susceptible = empfindlich
alnpdf-resistant = RESISTENT
alnpdf-no-verdict = keine Aussage zur Empfindlichkeit
alnpdf-created = Erstellt mit tb-explorer am {$date}
# Genkarte und Referenznamen
alnpdf-location = Lage im Gen: {$gene}, {$length} bp. Der Read deckt {$from} bis {$to} ab ({$covered} bp, {$identity} % Identität).
alnpdf-read-label = Read
alnpdf-primer-name = Primer {$name}
alnpdf-primer-legend = Sequenzierprimer (Bindungsstelle auf der Referenz schattiert)
alnpdf-primer-legend-amplicon = Primer von {$amplicon} (Bindungsstellen auf der Referenz schattiert)
alnpdf-shaded = Schattierte Basen weichen von {$reference} ab.
alnpdf-gene-of = {$gene} von {$species}
alnpdf-h37rv-numbering = {$gene} (H37Rv-Nummerierung)
alnpdf-pnca-numbering = pncA (H37Rv, c.-Nummerierung)
alnpdf-inha-numbering = inhA, HGVS c. (fabG1-Promotor negativ)
alnpdf-katg-numbering = katG, HGVS c.
alnpdf-rv0678-numbering = Rv0678 (mmpR5), HGVS c.
alnpdf-atpe-numbering = atpE, HGVS c.
alnpdf-etha-numbering = ethA, HGVS c.
alnpdf-ddn-numbering = ddn (Rv3547), HGVS c.
alnpdf-embb-numbering = embB, HGVS c.
alnpdf-gyra-numbering = gyrA, HGVS c.
alnpdf-rpsl-numbering = rpsL, HGVS c.
alnpdf-tlya-numbering = tlyA, HGVS c.
alnpdf-rrdr-codons = RRDR Codons {$from}-{$to}
# Urteil über den ganzen Read
alnpdf-subject-called = Gelesener Teil der ausgewerteten Region
alnpdf-subject-whole = Ganzer Read
alnpdf-subject-read = Read
alnpdf-stretch = {$from} bis {$to}, {$length} bp
alnpdf-range = {$from} bis {$to}
alnpdf-and = und
alnpdf-verdict-not-reached = Der Read erreicht die ausgewertete Region nicht ({$stretch}).
alnpdf-verdict-identical = {$subject} ({$stretch}) identisch mit {$other}.
alnpdf-verdict-identical-wt = {$subject} ({$stretch}) identisch mit {$other}: Wildtyp.
alnpdf-verdict-no-difference = Kein Unterschied zu {$other} im Read ({$stretch}), aber {$unread}
alnpdf-verdict-differs = {$subject} ({$stretch}) weicht von {$other} ab, an {$differences}.
alnpdf-outside-called = Außerhalb der ausgewerteten Region (gelesen {$ranges}, nicht beurteilt): {$shows}
alnpdf-outside-identical = identisch mit {$other}.
alnpdf-outside-differs = weicht von {$other} ab, an {$differences}.
alnpdf-unread = { $count ->
    [one] 1 Base nicht gelesen (N).
   *[other] {$count} Basen nicht gelesen (N).
}
alnpdf-positions = { $count ->
    [one] 1 Position
   *[other] {$count} Positionen
}: {$list}
alnpdf-and-more = und {$count} weitere
alnpdf-mixed = gemischt
# Regionentabelle
alnpdf-regions-title = Gelesene Regionen, Unterschiede zu {$reference}
alnpdf-col-feature = Merkmal
alnpdf-col-positions = Positionen
alnpdf-col-read-covers = Read deckt ab
alnpdf-col-differences = Unterschiede
alnpdf-col-unread = Ungelesen (N)
alnpdf-col-result = Resultat
alnpdf-complete = {$range} (vollständig)
alnpdf-partly-read = {$range} (teilweise gelesen)
alnpdf-status-resistance = Resistenz
alnpdf-status-variant = Variante / prüfen
alnpdf-status-marker = Speziesmarker
alnpdf-wild-type = Wildtyp
alnpdf-not-read = nicht gelesen
# Alignment-Blöcke und Tabelle der Stellen
alnpdf-trace-data = Chromatogramm
alnpdf-relevant-positions = Relevante Positionen
alnpdf-col-site = Stelle
alnpdf-col-position = Position
alnpdf-col-reference = Referenz
alnpdf-col-read = Read
alnpdf-col-detail = Detail
alnpdf-outside-read = (außerhalb des Reads)
alnpdf-no-sites-pnca = Keine Änderung an einer pncA-Katalogstelle im gelesenen Abschnitt (alle Stellen unten aufgeführt).
alnpdf-no-sites-defined = Für dieses Amplikon sind keine Resistenz- oder Signaturpositionen definiert.
alnpdf-no-sites = Keine Änderung an den Katalogpositionen im gelesenen Abschnitt.
# Stellen
alnpdf-erm41-t28 = T28: induzierbare Makrolidresistenz
alnpdf-erm41-susceptible = {$base}28: empfindlich
alnpdf-erm41-mixed-t28 = gemischte Base mit T
alnpdf-erm41-28-not-read = Position 28 nicht gelesen
alnpdf-erm41-massiliense = subsp. massiliense: erm(41) nicht funktionsfähig, empfindlich
alnpdf-erm41-pos-28 = Pos. 28
alnpdf-loss-of-function = Funktionsverlust
alnpdf-no-catalogue = kein Resistenzkatalog für diese Spezies
alnpdf-signature = Signatur {$position}: {$base}
alnpdf-sig403-t = T: subsp. chimaera
alnpdf-sig403-c = C: subsp. intracellulare
alnpdf-sig403-other = weder C noch T
alnpdf-sig403-note = M. intracellulare Position 403, {$meaning}
alnpdf-sig1248-a = A: M. marinum (und andere Spezies)
alnpdf-sig1248-g = G: M. ulcerans, falls der Read zum Paar marinum/ulcerans gehört
alnpdf-sig1248-other = weder A noch G
alnpdf-sig1248-note = E. coli Position 1248, {$meaning}
# pncA-Katalogseite
alnpdf-catalogue-title = Katalogstellen mit Grad Assoc w R oder Assoc w R - Interim: {$read} von {$total} im gelesenen Abschnitt, {$changed}
alnpdf-not-wild-type = { $count ->
    [0] alle Wildtyp
   *[other] {$count} nicht Wildtyp
}
alnpdf-catalogue-source = Stellen: WHO-Katalog der Mutationen im M. tuberculosis-Komplex, 2. Ausgabe (2023), wie von Jody Phelan, dem Autor von TBProfiler (github.com/jodyphelan/TBProfiler), in tbdb verteilt (github.com/jodyphelan/tbdb, mutations.csv bei {$commit}); TBProfiler wird von der immense-Pipeline des Instituts (gitlab.uzh.ch/appliedmicrobiologyresearch/immense) verwendet. Aufgeführt: jede Stelle mit einem Allel des Grades 'Assoc w R' oder 'Assoc w R - Interim', der Grade, die ein resistentes Resultat ergeben (alle WHO-Zeilen). Änderungen an anderen Stellen stehen in der Tabelle der Stellen.
alnpdf-grid-variant = Variante
alnpdf-grid-marker = Marker
alnpdf-outside-stretch = Außerhalb des gelesenen Abschnitts ({$count}): {$sites}
# Vergleichs-PDF
alnpdf-comparison-legend = Oben rechts: Anzahl Unterschiede. Unten links: % Identität. Verglichen über den Abschnitt, den beide Sequenzen abdecken; eine Lücke zählt als Unterschied.

## Befunde, Aussagen und Warnungen der Genmodule (Vorschau und PDFs; das CSV bleibt englisch)
call-poor-no-basecalls = keine Basecalls
call-poor-no-q20 = kein Teil des Reads erreicht Phred 20
call-poor-too-short = {$length} bp nach dem Qualitätstrimmen (Minimum {$minimum})
call-poor-low-quality = mittlere Qualität {$quality} (Minimum {$minimum})
call-poor-read-warning = SCHLECHTER READ: {$reason}.
call-not-mtbc-warning = NICHT DER M. TUBERCULOSIS-KOMPLEX: bester Treffer {$best} ({$identity} %), kein Komplex-Treffer >= {$minimum} % - Kontamination? Der Test ist nur für den Komplex.
call-mixed-trace-warning = GEMISCHTE KURVE: zweiter Peak an {$sites} von {$examined} Positionen - Mischkultur, Kontamination oder verrauschter Read? Chromatogramm prüfen.
call-cut-sites-warning = READ ZU KURZ: der Read endet vor {$sites} bewerteten Katalogpositionen seines Amplikons, eine Resistenzmutation dort wäre nicht gesehen worden - Read wiederholen, um sie abzudecken.
call-cut-sites-note = Bewertete Katalogpositionen hinter dem Readende, innerhalb des Amplikons und daher nicht beurteilt: {$sites}.
call-no-species-match = kein Treffer >= {$minimum} %
call-no-species-span = kein Alignment >= {$minimum} bp
call-no-species-assay = nicht zur Identifikation verwendet
call-undetermined = unbestimmt
call-position-undetermined = Position {$position} unbestimmt
call-erm41-position-mixed-t = Position 28 gemischt, enthält T
call-rrl-position-wt = A2058/A2059 Wildtyp
call-rrl-position-mutation = Mutation 2058/2059
call-rrl-position-undetermined = 2058/2059 unbestimmt
call-rrl-position-mixed = Mutation 2058/2059 (gemischter Basecall)
call-in-primer = {$labels}: im Primer, nicht prüfbar
call-lof = {$label}: Funktionsverlust
call-other-in-codon = andere Änderung im Codon, nicht {$label}
call-catalogue = Katalog {$name}
call-promoter-indel = Promotor-Indel (nicht beurteilt)
call-inframe-indel = In-frame-Indel (nicht beurteilt)
call-inframe-rrdr-indel = In-frame-RRDR-Indel
call-frameshift = Leserasterverschiebung (Read prüfen)
call-frameshift-no-trace = Leserasterverschiebung im Elektropherogramm nicht bestätigt (Read prüfen)
call-indel-no-trace = Katalog {$name} im Elektropherogramm nicht bestätigt (Read prüfen)
call-lof-frameshift = Funktionsverlust: Leserasterverschiebung
call-lof-stop-gained = Funktionsverlust: vorzeitiges Stopcodon
call-lof-start-lost = Funktionsverlust: Startcodon verloren
call-alternative-start = alternatives Startcodon {$codon}
call-unresolved-codon = unklares Codon (Read prüfen)
call-unresolved-base = unklare Base, Read prüfen
call-stop-codon = Stopcodon (Read prüfen)
call-premature-stop = vorzeitiges Stopcodon (Read prüfen)
call-mixed = gemischt
call-mixed-bases = gemischt {$bases}
call-mixed-untested = gemischt, nicht geprüft
call-untested = nicht geprüft
call-mutation-untested = Mutation, nicht geprüft
call-rrdr-rule = RRDR-Regel
call-interim = {$drug} (interim)
call-uncertain = unklare Bedeutung
call-protocol = Protokoll {$protocol}
call-double-half = Teil einer Doppelmutation in Protokoll {$protocol}
call-double-mutation = Protokoll {$protocol}, Doppelmutation
call-not-validated = [Katalog für diese Spezies nicht validiert]
call-rif-no-align = Der Read lässt sich nicht auf das rpoB-Gen von M. tuberculosis alignieren.
call-rif-susceptible = RRDR (Codons 426-452) Wildtyp. Voraussichtlich empfindlich auf Rifampicin.
call-rif-resistant = Voraussichtlich Rifampicinresistenz.
call-rif-check-read = Keine Aussage zu Rifampicin: Stopcodon oder Leserasterverschiebung gefunden; Read prüfen.
call-rif-rrdr-not-covered = Keine Aussage zu Rifampicin: Die RRDR (Codons 426-452) ist von diesem Read nicht abgedeckt.
call-rif-codons-not-read = { $count ->
    [one] Keine Aussage zu Rifampicin: RRDR-Codon {$codons} ist nicht gelesen (nicht abgedeckt, deletiert oder unklare Base).
   *[other] Keine Aussage zu Rifampicin: RRDR-Codons {$codons} sind nicht gelesen (nicht abgedeckt, deletiert oder unklare Base).
}
call-rif-ungraded = Keine Aussage zu Rifampicin: Eine gefundene Änderung ist im WHO-Katalog nicht als Resistenz eingestuft.
call-rrs-mtb-no-align = Der Read lässt sich nicht auf rrs von M. tuberculosis alignieren; Resistenz nicht beurteilt.
call-rrl-mtb-no-align = Der Read lässt sich nicht auf rrl von M. tuberculosis alignieren; Resistenz nicht beurteilt.
call-predicted-resistance = Voraussichtlich Resistenz gegen {$drugs}.
call-lzd-resistant = Voraussichtlich Linezolidresistenz: {$findings}.
call-not-read = {$sites} nicht gelesen (nicht abgedeckt, deletiert oder unklare Base); Resistenz nicht beurteilt.
call-no-resistance-at = Keine Resistenzmutation an {$sites} gefunden. Keine Aussage zur Empfindlichkeit.
call-no-catalogued-resistance-at = Keine katalogisierte Resistenzmutation an {$sites}; andere Varianten: {$others}. Keine Aussage zur Empfindlichkeit.
call-cds-resistant = Voraussichtlich {$drugs}-Resistenz: {$findings}.
call-cds-wild-type = {$gene}: Alle vom WHO-Katalog eingestuften Positionen wurden als Wildtyp gelesen (eingestuft für {$drugs}). Keine Aussage über Gene, die dieser Test nicht liest.
call-cds-wild-type-note = alle eingestuften {$gene}-Positionen Wildtyp
call-cds-no-resistance = Keine katalogisierte Resistenzmutation im gelesenen Abschnitt ({$read} von {$listed} Katalogpositionen). Keine Aussage zur Empfindlichkeit.
call-cds-no-sites = Der Read deckt keine Katalogposition dieses Gens ab; Resistenz nicht beurteilt.
call-inha-no-sites = Der Read deckt keine Katalogposition von inhA ab (Gen oder fabG1-Promotor); Resistenz nicht beurteilt.
call-katg-no-sites = Der Read deckt keine Katalogposition von katG ab; Resistenz nicht beurteilt.
call-rv0678-no-sites = Der Read deckt keine Katalogposition von Rv0678 ab; Resistenz nicht beurteilt.
call-atpe-no-sites = Der Read deckt keine Katalogposition von atpE ab; Resistenz nicht beurteilt.
call-etha-no-sites = Der Read deckt keine Katalogposition von ethA ab; Resistenz nicht beurteilt.
call-ddn-no-sites = Der Read deckt keine Katalogposition von ddn ab; Resistenz nicht beurteilt.
call-embb-no-sites = Der Read deckt keine Katalogposition von embB ab; Resistenz nicht beurteilt.
call-gyra-no-sites = Der Read deckt keine Katalogposition von gyrA ab; Resistenz nicht beurteilt.
call-rpsl-no-sites = Der Read deckt keine Katalogposition von rpsL ab; Resistenz nicht beurteilt.
call-tlya-no-sites = Der Read deckt keine Katalogposition von tlyA ab; Resistenz nicht beurteilt.
call-no-resistance-listed = Keine Resistenzmutation an den aufgeführten Positionen gefunden. Keine Aussage zur Empfindlichkeit.
call-no-catalogued-resistance-listed = Keine katalogisierte Resistenzmutation an den aufgeführten Positionen; andere Varianten: {$others}. Keine Aussage zur Empfindlichkeit.
call-warning-mixed = WARNUNG gemischter Read: Die Resistenz beruht auf einem gemischten Basecall, der auch ein empfindliches Allel enthält ({$sites}). Chromatogramm prüfen.
call-warning-erm41-mixed = WARNUNG gemischter Read: erm(41)-Position 28 ist ein gemischter Basecall, der T enthält (induzierbare Resistenz). Chromatogramm prüfen.
call-warning-hidden-peak = WARNUNG möglicherweise gemischter Read: zweiter Peak {$base} an E. coli {$ecoli} auf dem Vorwärtsstrang ({$second} gegenüber gerufenem A {$called}) ist nicht im Basecall. Nicht auf S verlassen. Chromatogramm prüfen.

## Zusammenfassender PDF-Bericht und Handy-Text der neuen Microsynth-Dateien
report-title = AB1-Empfindlichkeitsbericht
report-title-new-files = AB1-Bericht - neue Microsynth-Dateien
report-heading = {$title}  -  {$date}  ({ $count ->
    [one] {$count} Eintrag
   *[other] {$count} Einträge
})
report-col-file = Dateiname
report-col-gene = Gen
report-col-species-ncbi = Spezies (NCBI)
report-col-species-gtdb = Spezies (GTDB)
report-col-susceptible = Empfindlich
report-col-calls = Befunde
report-no-new-files = Keine neue Datei hat ein bekanntes Gen mit einem Treffer >= {$identity} % Identität.

## Zusammenfassung pro Probe (tb-sequencing/src/sample_summary.rs): das PDF; die CSV bleibt englisch
summary-title = AB1 Identifizierung pro Probe
summary-heading = {$title}  -  {$date}  ({ $count ->
    [one] {$count} Probe
   *[other] {$count} Proben
})
summary-col-sample = Probe
summary-col-status = Status
summary-col-identification = Identifizierung
summary-col-units = Kultur / Direktnachweis
summary-col-flags = Hinweise / nächste Schritte
summary-status-identified = identifiziert
summary-status-discordant = widersprüchlich
summary-status-contaminated = kontaminiert
summary-status-no-call = kein Resultat
summary-level-subspecies = Subspezies
summary-level-species = Spezies
summary-level-complex = Komplex
summary-level-genus = Gattung
summary-level-several-genera = mehrere Gattungen
summary-unit-culture = Kultur
summary-unit-direct = Direktnachweis
summary-unit = {$unit} ({$genes}): {$call}
summary-unit-discordant = widersprüchlich
summary-unit-no-call = kein Resultat
summary-reads-without-call = {$without} von {$reads} Reads ohne Resultat
summary-next-step = nächster Schritt: {$step}
summary-flag-reads-disagree = {$unit}: Die {$gene}-Reads widersprechen sich ({$reads})
summary-flag-culture-reads-disagree = {$unit}: Die {$gene}-Reads widersprechen sich ({$reads}) - Mischkultur, mehrere Kulturen oder Kontamination?
summary-flag-genes-disagree = {$unit}: {$genes} ({$call}) und {$gene} ({$other}) widersprechen sich
summary-flag-subspecies-disagree = {$unit}: {$genes} ({$call}) und {$gene} ({$other}) ergeben verschiedene Subspezies; Bericht auf Speziesebene
summary-note-16s-alone = {$unit}: 16S allein ergab {$call}; das Differenzierungsgen bestimmt die Spezies innerhalb der Gruppe
summary-flag-not-mycobacterial = {$file}: {$call} ist kein Mykobakterium, möglicherweise eine Kontamination
summary-note-direct-only = nur Direktnachweis: kein Kultur-Read mit Resultat
summary-flag-direct-differs = Direktnachweis ({$direct}) weicht von der Kultur ab ({$culture})
summary-flag-control-strain = {$call} ist der Genus+-Kontrollstamm des LightCycler-Laufs: Kontamination mit der Kontrolle ausschließen
summary-flag-mtbc-contamination = {$file}: {$call} in einer Kultur für die MTBC-Resistenzprüfung ({$drugs}): Kontamination
summary-flag-not-mtbc = {$file}: MTBC-Resistenztest, aber bester Treffer {$best} ({$identity} %), nicht der M. tuberculosis-Komplex - Kontamination?
summary-flag-sources-differ = {$file}: NCBI ({$ncbi}) und GTDB ({$gtdb}) haben kein Taxon gemeinsam - Alignments prüfen
summary-flag-mixed-trace = {$file}: zweiter Peak an {$sites} Positionen der Kurve - Mischkultur oder Kontamination?
summary-flag-cut-sites = {$file}: Read endet vor {$sites} bewerteten Katalogpositionen des Amplikons - eine Resistenzmutation dort wäre nicht gesehen worden
summary-step-rpob = rpoB-Sequenzierung
summary-step-erm41 = erm(41)-Sequenzierung (mit rpoB)
summary-step-hsp65 = hsp65-Sequenzierung + Photochromogenität
summary-step-rrs3end = Sequenzierung 16S 3'-Ende + Photochromogenität
summary-step-mtbc = Differenzierung (GenoType MTBC)
