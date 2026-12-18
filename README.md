# CVE Puls

**[Dashboard öffnen](https://godmodeai2025.github.io/CVEPuls/)** · [Zählweise](https://godmodeai2025.github.io/CVEPuls/#methodik) · [Abrufstatus](https://godmodeai2025.github.io/CVEPuls/#datenstand) · [Datenschutz](https://godmodeai2025.github.io/CVEPuls/#datenschutz) · [Impressum](https://godmodeai2025.github.io/MarkZimmermann/) · [Lizenzen und Haftung](https://godmodeai2025.github.io/CVEPuls/#lizenzen)

Wie viele eindeutige CVEs veröffentlicht die NVD pro Tag? Die deutschsprachige Demo zeichnet Tageswerte und ein gleitendes Sieben-Tage-Mittel. Sie startet mit **sechs Monaten**. Du kannst auch 30 Tage, drei Monate oder zwölf Monate wählen und die Werte als Tabelle ansehen oder als CSV herunterladen.

## Alles läuft im Browser

Die [HTML-Datei](docs/index.html) enthält die Oberfläche, die Schriften, Three.js und den Programmcode. **Im Projekt sind keine Schwachstellendaten hinterlegt.** Beim Öffnen lädt dein Browser die Daten über die öffentlichen Schnittstellen und berechnet die Statistik in einem Web Worker. Dafür ist eine Internetverbindung erforderlich. Die Seite läuft auf GitHub Pages oder lokal per Doppelklick.

- Der Fortschritt zeigt die geladenen Tage und den Stand jeder Quelle. Unter „Details“ findest du Empfangszeiten und mögliche Lücken. Die Kurve beginnt mit den jüngsten vollständigen Tagen.
- Die Abstände zwischen den Anfragen berücksichtigen die Abrufgrenzen der Anbieter. Plane beim ersten Besuch mehrere Minuten und je nach Zeitraum mehrere Dutzend Megabyte Datenverkehr ein. Die Jahresansicht lädt den älteren Zeitraum bei Bedarf nach.
- **Daten aktualisieren** prüft alle Quellen auf Änderungen und erhält den bisherigen Stand. **Stoppen** erhält die bereits ausgewerteten Tage im Tab. Unter „Details“ setzt du ausschließlich die gestoppten oder fehlgeschlagenen Abrufe fort. Fehlende Tagesabschnitte werden ausgelassen. Ein Strich kennzeichnet eine nicht verfügbare Quelle.
- **Im Browser merken** speichert auf Wunsch auch Zwischenstände lokal in IndexedDB. Beim nächsten Öffnen zeigt die Seite den letzten Stand und prüft Änderungen. **Cache löschen** entfernt die gespeicherten Daten und deaktiviert die Speicherung. Ohne Einwilligung bleibt der Stand im laufenden Tab.
- Das Projekt hat keinen eigenen Datenserver, keinen Proxy und keinen zeitgesteuerten Abruf. Beim Schließen des Tabs endet der Abruf.
- Die Quellen erhalten beim Abruf technische Verbindungsdaten wie deine IP-Adresse. Direkte Links auf Methodik, Datenschutz und Lizenzen warten mit dem Abruf bis zum Schließen des Hinweises. [Datenflüsse und Serverstandorte](https://godmodeai2025.github.io/CVEPuls/#datenfluesse)

## Wie funktioniert der Folgebesuch?

| Quelle | Abgleich mit vorhandenem Stand |
|---|---|
| NVD | Neue und geänderte CVEs über `lastModStartDate` und `lastModEndDate`, mit zehn Minuten Überlappung. Erst eine vollständige Änderungsliste ersetzt den alten Stand. Zurückweisungen werden berücksichtigt. Fehlende ältere Tage werden separat geladen. |
| BSI via CIRCL | Abfrage mit `since` ab dem letzten Stand und einem Tag Überlappung. Geänderte WID-Meldungen ersetzen die früheren Zuordnungen. |
| OpenCVE | GitHub-Versionsprüfung und [Vergleich geänderter Dateinamen](https://docs.github.com/en/rest/commits/commits#compare-two-commits). Erreicht der Vergleich die Grenze von 300 Dateien, werden die betroffenen Jahresverzeichnisse neu eingelesen. |
| CISA KEV | Versionsprüfung für die offizielle Katalogdatei. Bei einer neuen Fassung ist ein vollständiger Katalogabruf erforderlich. |

Der lokale Cache enthält Kennungen, Zuordnungen, Tage und den jeweiligen Abrufstand. Die Zustimmung liegt in `localStorage`. Quellenstände, die beim Öffnen älter als 30 Tage sind, werden verworfen. Die Speicherung hängt von den Browsereinstellungen ab. Bei lokal geöffneten Dateien oder im privaten Modus kann sie eingeschränkt sein. Für den verlässlichen Folgebesuch empfiehlt sich die GitHub-Pages-Adresse im selben Browserprofil.

Geteilte Internetanschlüsse können gemeinsame API-Grenzen haben. Der Browser verteilt die Anfragen zeitlich und wartet bei vorübergehenden NVD-Ausfällen zunehmend länger. In Browsern mit Web Locks koordiniert er auch parallele Anfragen mehrerer Tabs. Bei einer Störung wird der vorhandene Stand als solcher gekennzeichnet.

## Quellen und Zählweise

| Herkunft | Was der Browser verarbeitet |
|---|---|
| [NVD des NIST](https://nvd.nist.gov/developers/vulnerabilities) | Die NVD-API liefert CVE-ID, Veröffentlichungszeit und Status für die Tageszählung. |
| [BSI / CERT-Bund](https://wid.cert-bund.de/portal/wid/kurzinformationen) | [Vulnerability-Lookup von CIRCL](https://vulnerability.circl.lu/about) stellt öffentliche WID-Meldungen über eine browserzugängliche [API](https://vulnerability.circl.lu/.well-known/api-policy.json) bereit. Der Browser prüft Herausgeber, WID-Kennung und TLP-Freigabe und ordnet die referenzierten IDs zu. Die Übernahme kann zeitversetzt oder lückenhaft sein. Der Filter zeigt daher eine Teilmenge. |
| [CISA KEV](https://github.com/cisagov/kev-data) | Der offizielle GitHub-Spiegel des Katalogs kennzeichnet nachweislich ausgenutzte Schwachstellen. Die Zuordnung sagt nichts über den Zeitpunkt eines Angriffs aus. |
| [OpenCVE](https://docs.opencve.io/concepts/kb/) | Der Browser vergleicht die Dateinamen der [Knowledge Base](https://github.com/opencve/opencve-kb) aus dem aktuellen und den beiden vorherigen CVE-Jahrgängen. GitHub kann große [Verzeichnislisten kürzen](https://docs.github.com/en/rest/git/trees#get-a-tree). Der Filter zeigt deshalb eine Teilmenge. |

Für die Kurve zählt der Veröffentlichungstag in der NVD nach UTC. Jede normalisierte CVE-ID zählt einmal. Zurückgewiesene Einträge sind ausgeschlossen. Die anderen drei Quellen ordnen diesen IDs weitere Merkmale zu. Mehrere Meldungen oder eine spätere Aufnahme in einen Katalog erhöhen die Summe nicht. Die Zahlen der Quellenkarten können sich überschneiden. Zwei verschiedene CVE-IDs können denselben technischen Fehler beschreiben.

Die Kurve endet mit dem letzten abgelaufenen UTC-Tag. Der laufende Tag steht separat darunter. Das Sieben-Tage-Mittel umfasst jeweils den dargestellten Tag und seine sechs Vorgänger. Bis genügend Tage vorliegen, bleibt es offen. Der Quellenfilter begrenzt die Kurve und die oberen Kennzahlen. Die unteren Karten zeigen die Zuordnungen im gesamten gewählten Zeitraum, soweit dieser bereits geladen ist.

## Entwicklung

Für die lokale Entwicklung genügt Node.js ab Version 24. Der Build bündelt ausschließlich Programmcode, Gestaltung, Schriften und Lizenztexte. GitHub Pages veröffentlicht den Ordner `/docs` aus `main`.

```sh
npm ci --ignore-scripts
npm run build
npm test
node scripts/browser.mjs
```

Der optionale Browsertest benötigt einen installierten Chrome. Er erzeugt Testfälle zur Laufzeit und fängt die Datenanfragen lokal ab. `npm start` liefert die HTML-Datei zur Vorschau unter [127.0.0.1:4173](http://127.0.0.1:4173/) aus.

## Rechte und Verantwortung

Mark Zimmermann hat CVE Puls privat als unabhängiges Demoprojekt erstellt. Prüfe selbst anhand der Originalmeldungen und Herstellerhinweise, ob die Aussagen zutreffen und die Angaben vollständig und aktuell sind. Beurteile vor einer Sicherheitsentscheidung, welche Auswirkungen die gemeldeten Schwachstellen auf deine Systeme haben. Zwingende gesetzliche Ansprüche bleiben unberührt.

Die [MIT-Lizenz](LICENSE) gilt für den eigenen Programmcode. Die HTML-Datei enthält die Originalhinweise für Three.js (MIT), Manrope und JetBrains Mono (SIL Open Font License 1.1) sowie die [CVE-Nutzungsbedingungen](CVE-LICENSE.txt). CVE™ ist eine Marke der MITRE Corporation. © 1999–2026 The MITRE Corporation.

Für die Daten gelten die Bedingungen der jeweiligen Anbieter. Der CISA-KEV-Katalog steht unter CC0. TLP:WHITE und TLP:CLEAR regeln die Weitergabe und ersetzen keine Urheberrechtslizenz. Für die OpenCVE Knowledge Base wird keine allgemeine Weiterverwendungslizenz angenommen. Ausführliche Angaben und Links sind in der Seite eingebettet.

This product uses the NVD API but is not endorsed or certified by the NVD.
