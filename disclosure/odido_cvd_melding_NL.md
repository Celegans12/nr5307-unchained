**Aan:** Odido — Responsible disclosure, datalek@odido.nl
**Onderwerp:** Kwetsbaarheden en privacyrisico's in het Klik&Klaar-modem (Zyxel NR5307, firmware V1.00(ACJG.1)NR53_b17D0430)
**Van:** [JOUW NAAM], [JOUW CONTACTGEGEVENS]
**Datum:** [DATUM]

Beste Odido Security-team,

Hierbij meld ik een aantal beveiligings- en privacyproblemen in het Klik&Klaar-modem (Zyxel NR5307) met de door Odido
geleverde firmware V1.00(ACJG.1)NR53_b17D0430. Ik heb dit modem zelf in bezit en heb al het onderzoek gedaan op mijn
eigen toestel, vanaf mijn eigen thuisnetwerk. Ik heb geen enkel systeem van Odido benaderd of getest. In het
bijzonder heb ik de hieronder genoemde inloggegevens niet gebruikt.

De problemen in de firmware zelf meld ik ook bij Zyxel (PSIRT). Deze melding beperkt zich tot wat voor Odido en uw
klanten van belang is.

Ik volg graag uw CVD-beleid. Ik publiceer niets binnen **90 dagen** na deze melding, of eerder als er een oplossing
beschikbaar is, en verleng die termijn graag als u aantoonbaar aan een oplossing werkt. Wilt u de ontvangst bevestigen
en een contactpersoon en referentienummer doorgeven?

## Samenvatting

| # | Probleem | Ernst (mijn inschatting) |
|---|---|---|
| 1 | Gedeelde TR-069 (ACS)-inloggegevens in platte tekst in de firmware, identiek op alle modems | Hoog |
| 2 | Het modem controleert het certificaat van de ACS-server niet | Hoog |
| 3 | Een gewone klant-admin kan het ACS-wachtwoord uitlezen en beheerinstellingen wijzigen | Hoog |
| 4 | Gegevens van een vorige klant blijven op het modem staan, ook na een fabrieksreset | Hoog (privacy, AVG) |
| 5 | Het modem slaat alle DNS-verzoeken van alle apparaten van de klant op in flashgeheugen | Middel (privacy) |
| 6 | Modemcommando's (AT) zonder authenticatie bereikbaar vanaf het thuisnetwerk | Hoog |
| 7 | ACS-functie "X ZYXEL Script" staat aan in Odido's configuratie: wie zich als ACS voordoet, krijgt root | Hoog |
| 8 | Via de open AT-poort kan vanaf het thuisnetwerk firmware worden gedownload en geïnstalleerd; secure boot staat uit | Kritiek |
| 9 | Het modem geeft de gedeelde ACS-inloggegevens prijs aan een nep-ACS (Basic-auth, redirects) | Hoog |
| 10 | Kernbugs zitten in alle vier Odido-versies (b7 t/m b17); downgrade naar oudere firmware wordt vermoedelijk geaccepteerd | Middel |
| 11a | Gedeelde ACS-gegevens: geen apparaatgeheim, geroote klanten op het beheernetwerk, open connection-request-poort | Hoog |
| 11 | Overige firmwareproblemen (gemeld bij Zyxel) | Zie Zyxel-melding |

## Details

### 1. Gedeelde ACS-inloggegevens
In `/etc/rom_convert`, het bestand met Odido-specifieke instellingen in de firmware, staan de gebruikersnaam en het
wachtwoord waarmee het modem zich aanmeldt bij `acs.indetel.net:7548`. Ze staan er in platte tekst (15 + 15 tekens).
Ik heb (via hashes, zonder de waarden te tonen) vastgesteld dat de live configuratie van mijn modem exact dezelfde
gebruikersnaam gebruikt. Per modem verschilt alleen het `rid=`-deel van de URL, met daarin het IMSI.

Iedereen die de firmware uitpakt, kan zich daarom tegenover de ACS voordoen als een willekeurig modem, mits die het
beheernetwerk kan bereiken en een IMSI kent of raadt. Ik heb dit niet geprobeerd.
**Advies:** gebruik per modem unieke inloggegevens of clientcertificaten, en wissel de huidige gegevens.

### 2. ACS-certificaat wordt niet gecontroleerd
De TR-069-configuratie zet `X_ZYXEL_CheckCertificate` op `false`. Wie zich tussen modem en ACS kan plaatsen, kan zich
voordoen als de ACS. Hij kan dan instellingen wijzigen, het modem resetten, containers installeren of firmware
pushen. Zie de Zyxel-melding: de firmwarehandtekening is optioneel, dus ook niet-ondertekende firmware wordt
geïnstalleerd.
**Advies:** zet certificaatcontrole aan, met een vastgepinde CA.

### 3. Klant-admin kan beheergegevens uitlezen en wijzigen
Ingelogd met het gewone `admin`-account van de klant (niveau "medium") kan via een generieke URL van de
webinterface (`/cgi-bin/<iets>?oid=RDM_OID_MGMT_SRV`) het volledige TR-069-object worden uitgelezen, inclusief het
ACS-wachtwoord en het connection-request-wachtwoord in platte tekst. Supervisor-instellingen kunnen ook worden
gewijzigd. Ik heb dit getest met een onschuldige wijziging van het TR-069-interval (3600 → 3601) en die direct
teruggezet.

Elke klant, of iedereen met toegang tot een klantnetwerk en het admin-wachtwoord, kan dus de gedeelde ACS-gegevens
uit punt 1 bemachtigen.

### 4. Gegevens van vorige klant blijven bewaard (AVG)
Mijn modem is tweedehands. Op het datadeel van het flashgeheugen (`/data/xlog`) staan nog gegevens van de vorige
gebruiker, uit de periode april 2025 tot februari 2026:
- `NVLOG/system.log`: elke verbinding met datum, tijd en het toegekende publieke IP-adres.
- `pwrmonitor.txt`: elke 5 minuten spanning, vermogen en stroom, waaruit het gebruikspatroon van het huishouden
  blijkt.

Deze bestanden worden nooit geroteerd. Een fabrieksreset, via de knop of de webinterface, wist `xlog/` en `xnvfile/`
niet. Vermoedelijk is het modem in februari 2026 opnieuw geflasht (refurbished), maar ook daarbij zijn deze gegevens
blijven staan. IP-adressen met tijdstempels zijn persoonsgegevens, die Odido aan een klant kan koppelen.

Ook de crashdatabase van het modem (`/data/log/aee_exp`) overleeft een fabrieksreset. Die bevat kopieën van het
NVRAM van de 5G-module en is beveiligd met een wachtwoord dat op alle modems gelijk is.
**Advies:** wis bij refurbishment en bij een fabrieksreset ook `/data/xlog` en `/data/xnvfile` (logdelen), en
controleer modems die al zijn uitgegeven of doorverkocht.

### 5. DNS-logging van alle apparaten naar flash
dnsmasq draait met logging van alle verzoeken (`-q`). Die optie staat vast in het startscript en is geen instelling
die Odido of de klant kan uitzetten. Elk uur gaan alle logs naar een archief in flashgeheugen
(`/data/xlog/log.*.tar.gz`, ongeveer de laatste 5 dagen; bij mij ruim 245.000 regels). Daarin staan elk DNS-verzoek
per apparaat, DHCP-gegevens (MAC-adressen, apparaatnamen) en Wi-Fi-verbindingen. Ook deze logs overleven een
fabrieksreset.

Dit is gevoelige informatie over het internetgebruik van het hele huishouden. Ze is uit te lezen door iedereen die
het modem fysiek in handen krijgt en root-toegang verkrijgt (zie de Zyxel-melding; een publiek bekende methode).
**Advies:** zet de query-logging uit, of houd logs alleen in RAM.

### 6. AT-commando's zonder authenticatie
Op TCP-poort 17171 accepteert het modem vanaf het thuisnetwerk ruwe AT-commando's richting de 5G-module, zonder
wachtwoord. Ik heb alleen `AT` en `ATI` getest. Via de gastnetwerk-Wi-Fi en vanaf internet is de poort geblokkeerd.
Elk apparaat in het thuisnetwerk kan zo de mobiele verbinding beïnvloeden (banden, APN, verbreken) en via AT-antwoorden
het IMSI uitlezen.

### 7. Scriptdownload via TR-069 staat aan
In de door Odido geleverde configuratie staat `DownloadScriptTR69` op `true`. Een Download van het type
"X ZYXEL Script" wordt opgeslagen en als root uitgevoerd. In combinatie met punt 2 (geen certificaatcontrole) kan
iedereen die zich tussen modem en ACS plaatst, of zich als ACS voordoet, willekeurige code als root op klantmodems
uitvoeren. Daarnaast kan de ACS:
- met een Upload de volledige configuratie, inclusief alle wachtwoorden, naar een willekeurige URL laten sturen;
- de fabrieksinstellingen (ROM-D) vervangen, wat een fabrieksreset overleeft;
- via de Lifemote-functie een script laten downloaden (zonder certificaatcontrole) en als root uitvoeren.

Ook gewone `http://`-adressen worden geaccepteerd.
**Advies:** zet `DownloadScriptTR69` uit als die functie niet nodig is, en zet certificaatcontrole aan.

### 8. Firmware vervangen via de AT-poort; secure boot uit
De AT-poort uit punt 6 accepteert ook commando's die op de router zelf worden uitgevoerd. Op mijn eigen modem heb
ik zonder in te loggen het volgende vastgesteld:
1. Een download-commando haalt een willekeurig bestand op en zet het klaar als firmware-update. Ik gebruikte een
   onschuldig tekstbestand.
2. Een installatie-commando start vervolgens als root het OpenWrt-updateprogramma. Dat weigerde mijn tekstbestand bij
   de eerste controle; er is niets geflasht.
3. Een zelfgemaakt, niet-ondertekend archief kwam in de testmodus van het updateprogramma door alle overige
   controles. Deze route slaat namelijk de handtekeningcontrole van Zyxel volledig over.
4. Secure boot staat in de hardware (eFuses) uit. De bootloader controleert de firmware nog wel, maar het eerste
   opstartprogramma (preloader) wordt door niets gecontroleerd. Een aanvaller kan via deze route in elk geval
   oudere, officiële firmware terugzetten en de niet-gecontroleerde datadelen wijzigen; volledige blijvende controle
   vraagt daarnaast een aangepaste preloader (codeanalyse, niet getest).

Daarnaast heb ik met één AT-commando, zonder inloggen, een buffer overflow veroorzaakt in de AT-service (die als
root draait). De crash-analyse toont dat de programmateller volledig werd overschreven met mijn testbytes
(`0x4141…`). Dat is de basis voor het uitvoeren van eigen code. Een exploit heb ik bewust niet gemaakt.

Een apparaat in het thuisnetwerk kan daarom zeer waarschijnlijk blijvend andere firmware op het modem zetten,
zonder wachtwoord. Dat geldt ook voor een geïnfecteerd IoT-apparaat. De daadwerkelijke installatie heb ik bewust niet
uitgevoerd.

### 9. ACS-inloggegevens lekken naar een nep-ACS
De TR-069-client stuurt de (op alle modems gelijke) ACS-gebruikersnaam en -wachtwoord met Basic-authenticatie mee
als de server daarom vraagt. Bij een redirect stuurt hij ze ook door naar een andere host, zelfs over `http://`. In
combinatie met punt 2 kan wie zich één keer als ACS voordoet de gedeelde inloggegevens van alle modems verzamelen.
Daarnaast bevat elke Inform:
- het IMSI (in de URL);
- het serienummer;
- het publieke IP;
- het geheime connection-request-adres.

De inloggegevens kwamen pas in versie b11 in de firmware (`rom_convert`).

### 10. Versiegeschiedenis
Ik heb de vier Odido-firmwareversies vergeleken: b7D0528 (mei 2024), b9D0806 (aug 2024), b11D0326 (maart 2025) en
b17D0430 (april 2025). Ze zijn alle vier met dezelfde Zyxel-sleutels ondertekend en ik heb hun echtheid gecontroleerd.
- **Alle versies:** de open AT-poort, de scriptdownload via TR-069, de gedeelde ACS-instellingen zonder
  certificaatcontrole en de crash van de webinterface zonder inloggen.
- **b9:** daarin verdwenen de lage banden (B8/B20/B28/n28).
- **b11:** de "lockdown" sloot slechts een deel van de admin-toegang af.
- **Downgrade:** het modem accepteert vermoedelijk ook oudere versies, omdat er geen versiecontrole is.

Een update alleen lost deze problemen dus niet op zonder gerichte fixes van Zyxel.

### 11a. Wat de gedeelde ACS-gegevens mogelijk maken (aanvulling op punt 1)
Dit is afgeleid uit de firmware en de logs van mijn eigen modem. Ik heb niets op uw netwerk getest en de gegevens niet
gebruikt.
- **Geen apparaatgeheim.** Bij het aanmelden bij de ACS bewijst het modem zijn identiteit met niets dat per apparaat
  geheim is: geen eigen wachtwoord en geen clientcertificaat. De identiteit is alleen een bewering, namelijk het
  serienummer in de Inform en het IMSI in de `rid=`-parameter. Het serienummer volgt een voorspelbaar patroon (letter,
  jaar, week, volgnummer van 6 cijfers). Tenzij de ACS de bewering koppelt aan de simkaart of het beheer-IP-adres, kan
  wie de gedeelde gegevens heeft zich als een willekeurig ander modem aanmelden. Dan kan hij gegevens of opdrachten
  voor dat modem ontvangen, het record bij de ACS overschrijven of een eigen ConnectionRequestURL registreren. Bij
  o2/Telefónica Duitsland gaf precies deze situatie in 2015 toegang tot SIP-gegevens van andere klanten
  (RedTeam Pentesting, RT-SA-2015-005).
- **Klanten met root zitten op uw beheernetwerk.** Elk modem krijgt via de beheer-APN een adres in 100.64.0.0/10.
  Klanten die hun modem met een publiek bekende methode hebben geroot (zie de Tweakers-topics), hebben daarmee een
  shell op dat netwerk.
- **Connection-request-poort.** Het modem accepteert op de beheer-APN TCP 7547 van **elke** bron; er is geen
  bronfilter. Het URL-pad is de MD5-hash van het IP-adres van het modem en dus te berekenen. In de afhandeling
  hiervan zit een geheugenfout vóór de authenticatie (zie de Zyxel-melding). Of modems elkaar op de beheer-APN kunnen
  bereiken, hangt af van uw netwerksegmentatie. Dat kan ik niet zien en heb ik niet geprobeerd.
- **ACS-software.** Axiros AXESS had in 2024–2025 twee ernstige kwetsbaarheden, waaronder CVE-2024-56316: een
  blijvende DoS via een speciaal opgemaakte Inform, zonder inloggen. Met de gedeelde gegevens kan iedereen het
  Inform-pad van uw ACS bereiken.
- **Ook relevant:** het internet-APN van mijn modem heeft een publiek IPv4-adres. Inkomend verkeer wordt alleen door de
  laatste DROP-regel van de firewall tegengehouden (ongeveer 3.000 ongevraagde pakketten sinds de laatste boot). Eén
  wijziging in remote management via de ACS zou de webinterface, met de crash zonder inloggen, aan internet blootstellen.

**Advies:** per-apparaat-wachtwoorden volgens TR-069 Amendment 6 §3.4.4 (gebruikersnaam `OUI-Serial`, uniek
wachtwoord), de geclaimde identiteit koppelen aan de simkaart of het beheer-IP-adres, modem-naar-modem-verkeer op de
beheer-APN blokkeren, de AXESS-versie controleren op CVE-2024-56316, en de huidige gedeelde gegevens intrekken.

### 11. Overig
Overige firmwareproblemen meld ik bij Zyxel:
- een publiek bekende root-methode via de DDNS-instellingen;
- een crash van de webinterface zonder inloggen;
- het uitlezen van IMEI en cel-ID zonder inloggen;
- een optionele firmwarehandtekening;
- geen certificaatcontrole bij firmware-updates;
- vaste versleutelingssleutels.

Ze raken ook Odido-klanten. Ik verwijs graag naar die melding en deel technische details als u dat wenst.

## Vraag
In de bewaarde TR-069-logs zag ik dat de ACS elk uur verbinding maakt en daarbij onder andere de lijst met verbonden
Wi-Fi-apparaten opvraagt, met parameter key "AXTRACT PII". Kunt u toelichten welke gegevens Odido via TR-069 van
klantmodems verzamelt en hoe lang die worden bewaard?

Daarnaast hoor ik graag of de ACS de identiteit van een modem koppelt aan de simkaart of het beheer-IP-adres, en of
modems elkaar via de beheer-APN kunnen bereiken. Dan kan ik de ernst van punt 11a correct weergeven.

Met vriendelijke groet,
[JOUW NAAM]
