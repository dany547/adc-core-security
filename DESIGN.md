---
version: 1
name: ADC Core Security
description: WordPress security plugin — calm, trustworthy, native-first admin UI
inspiration:
  project: web-agency-new
  file: DESIGN.md
colors:
  agency-orange: "#f96004"
  agency-blue: "#688cc8"
  agency-dark: "#162237"
  agency-muted: "#1e293b"
  admin-ink: "#1d2327"
  admin-muted: "#50575e"
  admin-line: "#dcdcde"
  admin-surface: "#ffffff"
  success: "#00731b"
  success-icon: "#00a32a"
  warning: "#8a5d00"
  warning-icon: "#dba617"
  danger: "#b32d2e"
  danger-icon: "#d63638"
  info: "#0a4b78"
typography:
  family: "-apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
  heading-weight: 600
  body-size: "13px–14px"
rounded:
  default: "2px (WordPress admin native)"
spacing:
  base: "8px"
  panel-padding: "20px–30px"
---

# ADC Core Security — Design System

## Scop și principiu

Acest document guvernează interfața de administrare WordPress a pluginului ADC Core Security. Este **inspirat** de identitatea din `web-agency-new/DESIGN.md`, nu o copie a acesteia. Preia sursa cromatică Adcelerum — bleumarin, albastru și portocaliu — și o adaptează pentru o interfață utilitară, nativă WordPress, unde lizibilitatea și semnalele de securitate au prioritate asupra atmosferei de marketing.

Interfața trebuie să pară o extensie atent integrată în wp-admin, nu o aplicație SaaS separată. Folosește controalele și convențiile WordPress (`.wrap`, `nav-tab`, notices, tabelul `widefat`, butoane și `--wp-admin-theme-color`) în locul recreării lor.

## Direcție vizuală

- Luminoasă, sobră, clară și densă în informație; fundalurile albe și gri WordPress rămân suprafața de lucru.
- Bleumarinul și albastrul din proiectul-sursă apar ca accente rare pentru identitate, titluri secundare, legături ori evidențieri; portocaliul este accent de brand, nu culoare implicită pentru toate acțiunile.
- Fără hero-uri, gradient decorativ, glow, blur, animații ambientale sau umbre mari. Dashboard-ul este un instrument de operare.
- Evită colțurile rotunjite exagerat, pill controls și fonturi externe: acestea ar rupe limbajul nativ WordPress.
- Densitatea trebuie să susțină scanarea rapidă: titluri explicite, grupuri bine delimitate, valori importante aliniate și descrieri concise.

## Culoare și semnificație

- Suprafață: alb (`#fff`); suprafețe secundare foarte deschise (`#f6f7f7`); borduri WordPress (`#dcdcde`).
- Text principal: `#1d2327`; text secundar: `#50575e`. Nu folosi gri deschis pentru text mic.
- Accent de brand: albastrul WordPress activ (`--wp-admin-theme-color`, fallback `#2271b1`) este alegerea implicită pentru focus și acțiuni standard. `#688cc8` din proiectul-sursă este pentru accente vizuale și elemente necritice, nu text mic pe alb fără verificare de contrast.
- Portocaliu `#f96004` din sursă este un accent punctual (indicator, detaliu de identitate); nu-l folosi pentru mesaje de avertizare, butoane distructive sau text mic pe alb.
- Culorile de stare sunt semantice, nu de brand: succes (`#00731b` text, `#00a32a` pictogramă, fundal pal), avertizare (`#8a5d00`), eroare/critic (`#b32d2e`), informare (`#0a4b78`). Nu comunica niciodată starea doar prin culoare; adaugă etichetă și/sau icon.
- Păstrează culorile explicite de stare existente în `assets/css/adc-admin.css`, care au fost alese pentru contrast și rol. Nu le înlocui cu portocaliul/albastrul de brand.

## Tipografie și spațiere

- Folosește fontul sistem al wp-admin; nu încărca fonturi remote și nu substitui tipografia nativă cu Oswald/Geist Pixel din site-ul-sursă.
- Păstrează scala WordPress pentru corp și controale; titlurile pot avea greutate 600, fără dimensiuni editoriale supradimensionate.
- Construiește spațierea în pași de aproximativ 8px. Panourile pot avea 20–30px padding în funcție de densitate și lățime.
- Aliniază etichetele, valorile și comenzile repetate. Nu fixa lățimi care provoacă overflow la zoom sau pe ecrane înguste.

## Componente și interacțiuni

- **Navigare:** păstrează `nav-tab` WordPress și comportamentul său responsive; pe mobil filele pot derula orizontal, fără să se micșoreze textul.
- **Panouri:** suprafețe albe, contur discret și titlu clar. Folosește umbra doar dacă urmează convenția deja prezentă în wp-admin; nu construi un sistem propriu de elevation.
- **Butoane:** preferă clasele core WordPress (`button`, `button-primary`, `button-secondary`). Acțiunea principală trebuie să fie evidentă; confirmările distructive cer text explicit și culoare semantică, nu doar accent de brand.
- **Tabele și liste:** folosește markup semantic și convențiile `widefat`; antetele, valorile și acțiunile trebuie să rămână lizibile la zoom și pe mobil.
- **Stări:** pentru încărcare, succes, avertizare, eroare, gol și dezactivare, afișează text explicativ și păstrează feedback-ul în contextul acțiunii.
- **Focus și tastatură:** nu elimina indicatorii de focus WordPress. Orice control nou trebuie să poată fi operat doar cu tastatura și să aibă nume accesibil.
- **Motion:** minimă și funcțională; respectă `prefers-reduced-motion`. Nu anima layout-ul pentru ornament.

## Accesibilitate și securitate vizuală

- Țintește WCAG 2.1 AA pentru text și componente; verifică contrastul real pentru orice accent nou.
- Folosește HTML semantic, etichete asociate controalelor, ordinea logică a focusului și anunțuri accesibile pentru feedback dinamic (de exemplu `aria-live` când este necesar).
- Interfața nu trebuie să dezvăluie secrete sau valori sensibile implicit. Maschează credențialele și oferă dezvăluirea doar prin control explicit, cu etichetă accesibilă.
- Nu transforma recomandările de design în modificări ale comportamentului de securitate. Nonces, capabilități, validare/escaping și setările existente rămân guvernate de cod și de cerințele WordPress.

## Regula de implementare

Înainte de a introduce un stil nou, verifică `assets/css/adc-admin.css` și refolosește tokenul ori convenția existentă dacă se potrivește. Designul din `web-agency-new` este sursă de inspirație pentru paletă și caracter, nu dependență runtime: pluginul trebuie să funcționeze și să arate coerent fără acel repository sau fișier.
