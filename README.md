Begleitendes Repository zum Proof of Concept (NIST CSF 2.0)
Dieses Repository dient der Dokumentation der technischen Umsetzung des im Rahmen der Diplomarbeit entwickelten Proof of Concepts. 
Es enthält die Konfigurationsdateien und Skripte, die für den Aufbau und den Betrieb der Testumgebung verwendet wurden.

Der Produktivserver ubuntu-4gb-nbg1-1 in Nürnberg dient als öffentlich erreichbares Angriffsziel und hostet die zu schützenden Dienste. Er wird mit Ansible gehärtet und durch Falco lokal überwacht. 
Sicherheitsereignisse und Logs werden über den Wazuh Agenten an die zentrale Sicherheitsplattform weitergeleitet.

Der Sicherheitsserver ubuntu-8gb-hel1-2 in Helsinki übernimmt die zentrale Analyse und Reaktion. 
Hier laufen der Wazuh Manager zur Verarbeitung und Korrelation von Logs sowie ein SOAR Dienst zur automatisierten Incident Response. 
Die Trennung beider Systeme folgt dem Prinzip der Netzwerksegmentierung und schützt die Steuerungsebene vor direktem Zugriff im Falle einer Kompromittierung.

Produktivserver
  falco/
    Konfiguration und Regeln für die Laufzeitüberwachung und Angriffserkennung
  wazuh/
    Wazuh Agent zur Sammlung und Weiterleitung von Sicherheitsereignissen und Logs
  scripts/
    Automatisierungs und Wartungsskripte für SOAR Integration und Backups
  reports/
    Audit Ergebnisse, Sicherheitsberichte und Systeminventar
    
Sicherheitsserver
  wazuh/
    Zentrale Wazuh Manager Konfiguration für Analyse, Korrelation und Active Response
  soar/
    Automatisierte Incident Response und Remediation Logik
  reports/
    Vorfallsdokumentation und Protokollierung der SOAR Aktivitäten
  tests/
    Validierung, KPI Messung und automatisierte Funktionstests des PoC

tests/
  Enthält das zentrale Testframework run_poc_tests.sh zur automatisierten Validierung des gesamten Proof of Concept. 
  Das Skript überprüft die vollständige Detection und Response Pipeline von Falco über Wazuh bis zum SOAR Webhook. 
  Dazu werden simulierte Sicherheitsereignisse und synthetische JSON Payloads erzeugt, automatisiert verarbeitet und hinsichtlich Erkennung, Klassifizierung, Reaktionszeit und Remediation ausgewertet. 
  Zusätzlich misst das Framework KPIs wie MTTD, MTTR, Event Coverage, Asset Coverage sowie die Erfolgsrate automatisierter Gegenmaßnahmen und dokumentiert die Ergebnisse im KPI Report.
