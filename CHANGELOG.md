# Security

## 5.2.0

### Hinweise & bekannte Probleme

- keine

### Umgesetzte Tickets

#### Dokumentation

- `IFS-5917` Zero-Trust-Prinzip als übergreifendes Architekturprinzip im Security-Konzept ergänzt
- `IFS-5212` Beschreibung der Authentifizierungsmethode "signed JWT by ClientSecret" und ihrer Verwendung durch externe Anwendungen ergänzt
- `IFS-5826` Anpassung des Security-Konzepts gemäß StB-ADR058 zur Nicht-Auswertung 
des BHKNZ bei der Authentifizierung direkt im IAM-Service verwalteter Clients

#### Features

- `IFS-5827` Implementierung der Nicht-Auswertung des BHKNZ bei Clients gemäß StB-ADR058

#### Bug-Fixes

- keine

#### Interne Anpassungen

- keine

### Durchzuführende Aktionen vor dem ersten Einsatz

- keine

### DEPENDENCY UPGRADES

- Update com.github.spotbugs:spotbugs-maven-plugin von Version 4.10.3.0 auf 4.10.5.0
- Update org.cyclonedx:cyclonedx-maven-plugin von Version 2.9.2 auf 2.9.3
- Update org.springframework.boot:spring-boot-dependencies von Version 4.1.0 auf 4.2.0
- Update org.codehaus.mojo:tidy-maven-plugin von Version 1.4.0 auf 1.5.1
- Update org.apache.maven.plugins:maven-compiler-plugin von Version 3.15.0 auf 3.16.0
- Update org.jacoco:jacoco-maven-plugin von Version 0.8.15 auf 0.8.16
- Update org.apache.maven.plugins:maven-enforcer-plugin von Version 3.6.3 auf 3.7.0
- Update org.sonatype.central:central-publishing-maven-plugin von Version 0.11.0 auf 0.12.0
- Update org.apache.maven.plugins:maven-surefire-plugin von Version 3.5.6 auf 3.7.0
- Update org.codehaus.mojo:flatten-maven-plugin von Version 1.8.0 auf 1.10.1