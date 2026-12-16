cosmic-files = COSMIC Dateien
empty-folder = Leerer Ordner
empty-folder-hidden = Leerer Ordner (hat versteckte Elemente)
no-results = Keine Ergebnisse gefunden
filesystem = Dateisystem
home = Benutzerordner
networks = Netzwerke
notification-in-progress = Dateivorgänge werden ausgeführt
trash = Papierkorb
recents = Zuletzt verwendet
undo = Rückgängig
today = Heute
# Optionen für die Desktop-Ansicht
desktop-view-options = Optionen für die Desktop-Ansicht ...
show-on-desktop = Auf Desktop anzeigen
desktop-folder-content = Inhalt des Desktop-Ordners
mounted-drives = Eingehängte Laufwerke
trash-folder-icon = Ordnersymbol des Papierkorbs
icon-size-and-spacing = Symbolgröße und -abstand
icon-size = Symbolgröße
grid-spacing = Rasterabstand
# Listenansicht
name = Name
modified = Geändert
trashed-on = In den Papierkorb verschoben
size = Größe
# Fortschrittsfußzeile
details = Details
dismiss = Meldung verwerfen
operations-running =
    { $running } { $running ->
        [one] laufender Vorgang
       *[other] laufende Vorgänge
    } ({ $percent } %) ...
operations-running-finished =
    { $running } { $running ->
        [one] laufender Vorgang
       *[other] laufende Vorgänge
    } ({ $percent } %), { $finished } abgeschlossen ...
pause = Pause
resume = Fortsetzen

# Dialoge


## Komprimieren-Dialog

create-archive = Archiv erstellen

## Entpacken-Dialog

extract-password-required = Passwort erforderlich
extract-to = Entpacken nach ...
extract-to-title = In Ordner entpacken

## Dialog zum Leeren des Papierkorbs

empty-trash = Papierkorb leeren
empty-trash-warning = Elemente im Papierkorb werden endgültig gelöscht

## Einhängefehler-Dialog

mount-error = Zugriff auf Laufwerk nicht möglich
# Neue(r) Datei/Ordner-Dialog
create-new-file = Neue Datei erstellen
create-new-folder = Neuen Ordner erstellen
file-name = Dateiname
folder-name = Ordnername
file-already-exists = Eine Datei mit diesem Namen existiert bereits
folder-already-exists = Ein Ordner mit diesem Namen existiert bereits
name-hidden = Mit „.“ beginnende Namen werden versteckt
name-invalid = Name darf nicht „{ $filename }“ sein
name-no-slashes = Name darf keine Schrägstriche enthalten
# Öffnen/Speichern-Dialog
cancel = Abbrechen
create = Erstellen
open = Öffnen
open-file = Datei öffnen
open-folder = Ordner öffnen
open-in-new-tab = In neuem Tab öffnen
open-in-new-window = In neuem Fenster öffnen
open-item-location = Speicherort des Elements öffnen
open-multiple-files = Mehrere Dateien öffnen
open-multiple-folders = Mehrere Ordner öffnen
save = Speichern
save-file = Datei speichern

## Öffnen-mit-Dialog

open-with-title = Wie möchtest du „{ $name }“ öffnen?
browse-store = { $store } durchsuchen
other-apps = Andere Anwendungen
related-apps = Ähnliche Anwendungen

## Endgültig-löschen-Dialog

selected-items = Die { $items } ausgewählten Elemente
permanently-delete-question = Endgültig löschen?
delete = Löschen
permanently-delete-warning = { $target } wird endgültig gelöscht. Diese Aktion kann nicht rückgängig gemacht werden.
# Umbenennen-Dialog
rename-file = Datei umbenennen
rename-folder = Ordner umbenennen
# Ersetzen-Dialog
replace = Ersetzen
replace-title = „{ $filename }“ existiert bereits an diesem Ort
replace-warning = Möchtest du sie durch diejenige ersetzen, die du gerade speicherst? Beim Ersetzen wird ihr Inhalt überschrieben.
replace-warning-operation = Möchtest du sie ersetzen? Beim Ersetzen wird ihr Inhalt überschrieben.
original-file = Originaldatei
replace-with = Ersetzen mit
apply-to-all = Auf alle anwenden
keep-both = Beide behalten
skip = Überspringen

## Dialog zum Festlegen als ausführbar und starten

set-executable-and-launch = Als ausführbar festlegen und starten
set-executable-and-launch-description = Möchtest du „{ $name }“ als ausführbar festlegen und starten?
set-and-launch = Festlegen und starten

## Metadaten-Dialog

open-with = Öffnen mit
owner = Eigentümer
group = Gruppe
other = Andere

### Modus 0

none = Keine

### Modus 1 (ungewöhnlich)

execute-only = Nur ausführen

### Modus 2 (ungewöhnlich)

write-only = Nur schreiben

### Modus 3 (ungewöhnlich)

write-execute = Schreiben und ausführen

### Modus 4

read-only = Nur lesen

### Modus 5

read-execute = Lesen und ausführen

### Modus 6

read-write = Lesen und schreiben

### Modus 7

read-write-execute = Lesen, schreiben und ausführen

## Fehlerdialog zum gewünschten Pfad

favorite-path-error = Fehler beim Öffnen des Verzeichnisses
favorite-path-error-description =
    „{ $path }“ kann nicht geöffnet werden
    „{ $path }“ existiert möglicherweise nicht oder du hast keine Berechtigung zum Öffnen

    Möchtest du es aus der Seitenleiste entfernen?
remove = Entfernen
keep = Behalten

# Kontextseiten


## Über


## Netzlaufwerk hinzufügen

add-network-drive = Netzlaufwerk hinzufügen
connect = Verbinden
connect-anonymously = Anonym verbinden
connecting = Wird verbunden ...
domain = Domain
enter-server-address = Serveradresse eingeben
network-drive-description =
    Serveradressen enthalten ein Protokollpräfix und eine Adresse.
    Beispiele: ssh://192.168.0.1, ftp://[2001:db8::1]

### Achte darauf, dass das Komma, das die Spalten trennt, erhalten bleibt

network-drive-schemes =
    Verfügbare Protokolle,Präfix
    AppleTalk,afp://
    File Transfer Protocol,ftp:// oder ftps://
    Network File System,nfs://
    Server Message Block,smb://
    SSH File Transfer Protocol,sftp:// oder ssh://
    WebDav,dav:// oder davs://
remote-drive-description =
    Geben Sie eine SSH-Adresse ein: ssh://[benutzer@]host[:port][/pfad], zum Beispiel ssh://alice@cluster.example.org/home/alice. sftp:// funktioniert auch.
    Die Anmeldung erfolgt mit Ihrem SSH-Schlüssel (ssh-agent, ~/.ssh/config oder ~/.ssh/id_*), nicht mit einem Passwort.
network-drive-error = Zugriff auf Netzlaufwerk nicht möglich
password = Passwort
remember-password = Passwort merken
try-again = Erneut versuchen
username = Benutzername

## Vorgänge

cancelled = Abgebrochen
edit-history = Verlauf bearbeiten
history = Verlauf ...
no-history = Keine Einträge im Verlauf.
pending = Ausstehend
progress = { $percent } %
progress-cancelled = { $percent } %, abgeschlossen
progress-paused = { $percent } %, pausiert
failed = Fehlgeschlagen
complete = Abgeschlossen
compressing =
    { $items } { $items ->
        [one] Element wird
       *[other] Elemente werden
    } von „{ $from }“ nach „{ $to }“ komprimiert ({ $progress }) ...
compressed =
    { $items } { $items ->
        [one] Element wurde
       *[other] Elemente wurden
    } von „{ $from }“ nach „{ $to }“ komprimiert
copy_noun = Kopie
creating = „{ $name }“ in „{ $parent }“ wird erstellt
created = „{ $name }“ in „{ $parent }“ wurde erstellt
copying =
    { $items } { $items ->
        [one] Element wird
       *[other] Elemente werden
    } von „{ $from }“ nach „{ $to }“ kopiert ({ $progress }) ...
copied =
    { $items } { $items ->
        [one] Element wurde
       *[other] Elemente wurden
    } „{ $from }“ nach „{ $to }“ kopiert
deleting =
    { $items } { $items ->
        [one] Element wird
       *[other] Elemente werden
    } aus dem { trash } gelöscht ({ $progress }) ...
deleted =
    { $items } { $items ->
        [one] Element wurde
       *[other] Elemente wurden
    } aus dem { trash } gelöscht
emptying-trash = { trash } wird geleert ({ $progress }) ...
emptied-trash = { trash } geleert
extracting =
    { $items } { $items ->
        [one] Element wird
       *[other] Elemente werden
    } von „{ $from }“ nach „{ $to }“ entpackt ({ $progress }) ...
extracted =
    { $items } { $items ->
        [one] Element wurde
       *[other] Elemente wurden
    } von „{ $from }“ nach „{ $to }“ entpackt
setting-executable-and-launching = „{ $name }“ wird als ausführbar festgelegt und gestartet
set-executable-and-launched = „{ $name }“ als ausführbar festgelegt und gestartet
setting-permissions = Berechtigungen für „{ $name }“ werden auf { $mode } festgelegt
set-permissions = Berechtigungen für „{ $name }“ auf { $mode } festlegen
moving =
    { $items } { $items ->
        [one] Element wird
       *[other] Elemente werden
    } von „{ $from }“ nach „{ $to }“ verschoben ({ $progress }) ...
moved =
    { $items } { $items ->
        [one] Element wurde
       *[other] Elemente wurden
    } von „{ $from }“ nach „{ $to }“ verschoben
permanently-deleting =
    { $items } { $items ->
        [one] Element wird
       *[other] Elemente werden
    } endgültig gelöscht
permanently-deleted =
    { $items } { $items ->
        [one] Element wurde
       *[other] Element wurden
    } endgültig gelöscht
renaming = „{ $from }“ wird in „{ $to }“ umbenannt
renamed = „{ $from }“ wurde in „{ $to }“ umbenannt
restoring =
    { $items } { $items ->
        [one] Element wird
       *[other] Elemente werden
    } aus dem { trash } wiederhergestellt ({ $progress }) ...
restored =
    { $items } { $items ->
        [one] Element wurde
       *[other] Elemente wurden
    } aus dem { trash } wiederhergestellt
unknown-folder = unbekannter Ordner

## Öffnen mit

menu-open-with = Öffnen mit ...
default-app = { $name } (Standard)

## Details anzeigen

show-details = Details anzeigen ...
type = Typ: { $mime }
items = Elemente: { $items }
item-size = Größe: { $size }
item-created = Erstellt: { $created }
item-modified = Geändert: { $modified }
item-accessed = Zugegriffen: { $accessed }
calculating = Wird berechnet ...

## Einstellungen

settings = Einstellungen
single-click = Mit einem Klick öffnen

### Aussehen

appearance = Aussehen
theme = Thema
match-desktop = An Desktop anpassen
dark = Dunkel
light = Hell

### Zum Suchen tippen

type-to-search = Zum Suchen tippen
type-to-search-recursive = Durchsucht den aktuellen Ordner und alle Unterordner
type-to-search-enter-path = Gib den Pfad zum Verzeichnis oder zur Datei ein
# Kontextmenü
add-to-sidebar = Zur Seitenleiste hinzufügen
compress = Komprimieren ...
delete-permanently = Endgültig löschen
extract-here = Entpacken
new-file = Neue Datei ...
new-folder = Neuer Ordner ...
open-in-terminal = Im Terminal öffnen
move-to-trash = In den Papierkorb verschieben
restore-from-trash = Aus dem Papierkorb wiederherstellen
remove-from-sidebar = Aus der Seitenleiste entfernen
sort-by-name = Nach Name sortieren
sort-by-modified = Nach Änderung sortieren
sort-by-size = Nach Größe sortieren
sort-by-trashed = Nach Löschzeitpunkt sortieren

## Desktop

change-wallpaper = Hintergrundbild ändern ...
desktop-appearance = Desktop-Aussehen ...
display-settings = Anzeigeeinstellungen ...

# Menü


## Datei

file = Datei
new-tab = Neuer Tab
new-window = Neues Fenster
reload-folder = Ordner neu laden
rename = Umbenennen ...
close-tab = Tab schließen
quit = Beenden

## Bearbeiten

edit = Bearbeiten
cut = Ausschneiden
copy = Kopieren
paste = Einfügen
select-all = Alles auswählen

## Ansicht

zoom-in = Hineinzoomen
default-size = Standardgröße
zoom-out = Herauszoomen
view = Ansicht
grid-view = Rasteransicht
list-view = Listenansicht
show-hidden-files = Versteckte Dateien anzeigen
list-directories-first = Verzeichnisse zuerst auflisten
gallery-preview = Galerie-Vorschau
menu-settings = Einstellungen ...
menu-about = Über COSMIC Dateien ...

## Sortieren

sort = Sortierung
sort-a-z = A-Z
sort-z-a = Z-A
sort-newest-first = Neueste zuerst
sort-oldest-first = Älteste zuerst
sort-smallest-to-largest = Von klein nach groß
sort-largest-to-smallest = Von groß nach klein
repository = Repositorium
empty-trash-title = Papierkorb leeren?
copy-to-title = Kopierziel auswählen
copy-to-button-label = Kopieren
support = Unterstützung
progress-failed = { $percent } %, fehlgeschlagen
removing-from-recents =
    { $items } { $items ->
        [one] Element wird
       *[other] Elemente werden
    } aus { recents } entfernt
removed-from-recents =
    { $items } { $items ->
        [one] Element wurde
       *[other] Elemente wurden
    } aus { recents } entfernt
eject = Auswerfen
type-to-search-select = Wählt die erste übereinstimmende Datei oder den ersten übereinstimmenden Ordner aus
pasted-image = Eingefügtes Bild
pasted-text = Eingefügter Text
pasted-video = Eingefügtes Video
copy-to = Kopieren nach ...
show-recents = Ordner zuletzt verwendeter Elemente in der Seitenleiste
clear-recents-history = Verlauf zuletzt verwendeter Elemente leeren
comment = Dateimanager für den COSMIC Desktop
keywords = Ordner;Manager;
move-to-button-label = Verschieben

menu-tb-profiler-settings = TB profiler Einstellungen...
tb-profiler-settings = TB profiler Einstellungen
show-sequence-analysis = Sequenzanalyse anzeigen
sequence-analysis = Sequenzanalyse
run-tb-profiler = TB-Profiler Starten
delete-tb-profiler-results = TB-Profiler Resultate löschen
delete-tb-profiler-results-title = TB-Profiler Resultate löschen?
delete-tb-profiler-results-warning = Alle Dateien in {$dir} auf dem Server werden endgültig gelöscht.
remote-host-key-title = Diesem Server vertrauen?
remote-host-key-body = {$host} ist noch nicht in Ihrer ~/.ssh/known_hosts eingetragen, seine Identität kann daher nicht automatisch bestätigt werden. Der Fingerabdruck seines {$algorithm}-Hostschlüssels lautet:

    {$fingerprint}

    Fahren Sie nur fort, wenn er mit dem vom Administrator des Servers veröffentlichten Fingerabdruck übereinstimmt. Der Schlüssel wird in ~/.ssh/known_hosts gespeichert und bei jeder weiteren Verbindung geprüft.
remote-host-key-accept = Vertrauen und verbinden
remote-delete-warning = {$target} wird endgültig vom Server gelöscht. Es gibt keinen Papierkorb, dies kann nicht rückgängig gemacht werden.
delete-remote-files = Remote Dateien löschen
delete-remote-file = Remote Datei löschen
tb-profiler-error = TB Profiler Error
delete-remote-files-error = Einige Dateien auf dem Server konnen nicht gelöscht werden
tb-profiler-success = TB-Profiler gestarted
ok = OK
delete-remote-files-success = Dateien erfolgreich auf Remote gelöscht
move-to-title = Verschiebeziel auswählen
remove-from-recents = Aus den zuletzt verwendeten Elementen entfernen
move-to = Verschieben nach ...
copy-path = Pfad kopieren
mixed = Gemischt
context-action = Kontextaktion
context-action-confirm-title = „{ $name }“ ausführen?
context-action-confirm-warning =
    Dies wird ausgeführt auf { $items } { $items ->
        [one] Element
       *[other] Elementen
    }.
run = Ausführen
rename-confirm = Umbenennen
checksum = { $kind } Prüfsumme
calculate = Berechnen
error = Fehler
sidebar-label = Bezeichnung der Seitenleiste
search-application = Nach App-Name suchen
change-sidebar-label = Bezeichnung der Seitenleiste ändern

export-alignment-pdf = Alignment-PDF exportieren
creating-alignment-pdfs = Alignment-PDFs werden erstellt…
alignment-pdfs-written = Alignment-PDFs gespeichert: {$count}

## Alignment-PDFs (src/sequencing/alignment_pdf): Text in den PDFs und in der Export-Zusammenfassung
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
alnpdf-created = Erstellt mit cosmic-files am {$date}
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

## Sequenzanalyse-Bereich (AB1-Vorschau)
seq-chromatogram-unavailable = Chromatogramm für {$gene} ist nicht verfügbar.
seq-loading-chromatogram = Chromatogramm wird geladen…
seq-no-species = {$gene} ({$source}): Keine Spezies aus den {$gene}-Treffern bestimmt.
seq-species-identification = Speziesbestimmung ({$gene}, Datenbank {$source}):
seq-identity-line = Sequenzidentität zu {$species}: {$identity} % über {$length} bp
seq-identity-span = {$identity} %, {$length} bp
seq-erm41-massiliense = M. abscessus subsp. massiliense: erm(41) ist nicht funktionsfähig.
seq-erm41-lof = erm(41) trägt eine Loss-of-Function-Mutation.
seq-macrolide-susceptible = Voraussichtlich empfindlich auf Makrolide.
seq-macrolide-inducible = Voraussichtlich induzierbare Makrolidresistenz.
seq-rrl-wt = E. coli-Positionen A2058 und A2059 sind Wildtyp (makrolidempfindlich).
seq-rrl-mutation = Mutation an E. coli A2058 und/oder A2059. Voraussichtlich Makrolidresistenz.
seq-rrl-wt-catalogued = A2058 und A2059 sind Wildtyp, aber eine katalogisierte Resistenzmutation wurde gefunden. Voraussichtlich Makrolidresistenz.
seq-rrl-mixed = Gemischter Basecall an E. coli A2058 und/oder A2059. Voraussichtlich Makrolidresistenz.
seq-rrl-catalogued = Katalogisierte Resistenzmutation gefunden. Voraussichtlich Makrolidresistenz.
seq-poor-read = Schlechter Read: {$reason}.
seq-best-alignment-below = Bestes Alignment: {$identity} % Identität, unter dem Minimum von {$minimum} %.
seq-no-alignment-min = Kein Alignment mit ≥ {$minimum} % Identität.
seq-aligning = Wird aligniert…
seq-show-anyway = Alignments trotzdem anzeigen
seq-show-below = Alignments unter {$minimum} % Identität anzeigen
seq-alignments-source = Alignments (Datenbank {$source}):
seq-open-file = {$file} öffnen
seq-download-file = {$file} herunterladen
seq-no-align-references = Die Sequenz lässt sich auf keine Referenz alignieren.
seq-no-align-pnca = Die Sequenz lässt sich nicht auf die pncA-Referenz alignieren.
seq-sequence-length = Sequenzlänge: {$length}
seq-trimmed-length = Getrimmte Sequenzlänge: {$length}
seq-average-quality = Mittlerer Qualitätswert: {$quality}
seq-erm41-identity-heading = Prozent Identität zu den erm(41)-Referenzen der abscessus-Subspezies:
seq-erm41-lof-snps = erm(41)-Loss-of-Function-SNPs:
seq-erm41-no-snps = Keine erm(41)-SNPs gefunden.
seq-ntm-db-commit = (Commit {$commit} des ntm-db-Repositorys)
seq-erm41-window = Gezeigt sind die Basen 19-39, Position 28 fett.
seq-reverse-complement = revers komplementär
seq-chelonae = 16S und rpoB: Mycobacteroides chelonae
seq-rif-heading = Befunde Rifampicinresistenz
seq-rif-source = (rpoB, WHO-Mutationskatalog):
seq-rif-not-mtb-rpob = Der Read lässt sich nicht auf das rpoB-Gen von M. tuberculosis alignieren.
seq-no-catalogued-mutation = Keine Mutation an einer Katalogstelle.
seq-rif-species-warning = Warnung: Der beste Speziestreffer ist nicht M. tuberculosis; der WHO-Katalog ist nur für den M. tuberculosis-Komplex validiert.
seq-undetermined = unbestimmt
seq-label-position-403 = 16S-Position 403
seq-position-403 = 16S-Position 403 = {$base} (T: subsp. chimaera, C: subsp. intracellulare)
seq-position-403-window = Gezeigt sind je 10 Basen beidseits von Position 403 (Soetaert et al. 2016; H37Rv rrs 455), diese fett.
seq-amikacin-not-covered = Die Amikacin-Positionen (rrs) sind von diesem Read nicht abgedeckt; Resistenz nicht beurteilt.
seq-amikacin-snps = 16S-rRNA-Amikacinresistenz-SNPs (rrs):
seq-16s-3end-species = 16S und 16S 3'-Ende: {$species}
seq-label-16s-3end = 16S 3'-Ende
seq-position-1248-window = Gezeigt sind je 10 Basen beidseits von E. coli-Position 1248, diese fett.
seq-position-1248 = 16S 3'-Ende Position 1248 = {$base}
seq-16s-3end-only = nur 16S 3'-Ende
seq-aminoglycoside-heading = Befunde Aminoglykosidresistenz
seq-rrs-source = (rrs, WHO-Mutationskatalog):
seq-streptomycin-not-covered = Die Streptomycin-Positionen sind von diesem Assay nicht abgedeckt.
seq-rrs-species-warning = Warnung: Der beste Speziestreffer ist nicht der M. tuberculosis-Komplex; der WHO-Katalog ist nur für diesen Komplex validiert.
seq-linezolid-heading = Befunde Linezolidresistenz
seq-rrl-mtb-source = (rrl, WHO-Mutationskatalog und Protokoll 32.43604):
seq-rplc-not-assessed = rplC (Linezolid, Protokoll 32.43617) wird hier nicht beurteilt.
seq-rrl-mtb-species-warning = Warnung: Der beste Speziestreffer ist nicht der M. tuberculosis-Komplex; Katalog und Protokoll gelten nur für diesen Komplex.
seq-macrolide-snps = 23S-rRNA-Makrolidresistenz-SNPs (rrl):
seq-rrl-window = Fett sind die Basen an den E. coli-Positionen 2058/2059.
seq-view-alignment = Alignment anzeigen ({$identity})
seq-pza-heading = Befunde Pyrazinamidresistenz
seq-pnca-source = (pncA, WHO-Mutationskatalog):
seq-catalogue-sites-read = Gelesene Katalogstellen: {$read} von {$listed}
seq-no-catalogued-sites = Keine Katalogstellen abgedeckt.
seq-all-wild-type = Alle gelesenen Stellen sind Wildtyp; keine weitere Änderung gefunden.
seq-pza-susceptible = Voraussichtlich empfindlich auf Pyrazinamid.
seq-pza-resistant = Voraussichtlich Pyrazinamidresistenz.

## Befunde, Aussagen und Warnungen der Genmodule (Vorschau und PDFs; das CSV bleibt englisch)
call-poor-no-basecalls = keine Basecalls
call-poor-no-q20 = kein Teil des Reads erreicht Phred 20
call-poor-too-short = {$length} bp nach dem Qualitätstrimmen (Minimum {$minimum})
call-poor-low-quality = mittlere Qualität {$quality} (Minimum {$minimum})
call-poor-read-warning = SCHLECHTER READ: {$reason}.
call-no-species-match = kein Treffer >= {$minimum} %
call-no-species-span = kein Alignment >= {$minimum} bp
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

## Zusammenfassung pro Probe (src/sequencing/sample_summary.rs): das PDF; die CSV bleibt englisch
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
summary-step-rpob = rpoB-Sequenzierung
summary-step-erm41 = erm(41)-Sequenzierung (mit rpoB)
summary-step-hsp65 = hsp65-Sequenzierung + Photochromogenität
summary-step-rrs3end = Sequenzierung 16S 3'-Ende + Photochromogenität
summary-step-mtbc = Differenzierung (GenoType MTBC)
