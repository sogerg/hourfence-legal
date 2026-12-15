/*
 * Hourfence — page de vérification statique (aucune donnée envoyée : le fragment # ne quitte pas
 * le navigateur). Lit la déclaration, la décompresse, vérifie la signature ed25519 avec la clé
 * incluse, affiche dans la langue du navigateur (ja, ko, de, en).
 * Le cœur (`lire`) est testé sous Node par src/__tests__/attestation.test.ts.
 */
(function () {
  "use strict";

  var ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  function deB64(s) {
    var out = [];
    var buf = 0;
    var bits = 0;
    for (var i = 0; i < s.length; i++) {
      var v = ALPHA.indexOf(s.charAt(i));
      if (v < 0) throw new Error("b64");
      buf = ((buf << 6) | v) & 0xffffff;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((buf >> bits) & 255);
      }
    }
    return new Uint8Array(out);
  }

  function outilsNavigateur() {
    return {
      subtle: globalThis.crypto && globalThis.crypto.subtle,
      inflerRaw: function (octets) {
        var ds = new DecompressionStream("deflate-raw");
        var flux = new Blob([octets]).stream().pipeThrough(ds);
        return new Response(flux).arrayBuffer().then(function (b) {
          return new Uint8Array(b);
        });
      },
    };
  }

  function empreinte(subtle, pub) {
    return subtle.digest("SHA-256", pub).then(function (h) {
      var o = new Uint8Array(h).slice(0, 8);
      var hex = "";
      for (var i = 0; i < o.length; i++) hex += (o[i] < 16 ? "0" : "") + o[i].toString(16);
      return hex.toUpperCase().match(/.{4}/g).join("-");
    });
  }

  /** @returns Promise<{etat: "valide"|"invalide"|"illisible"|"nonPrisEnCharge", charge?, empreinte?}> */
  function lire(fragment, outils) {
    outils = outils || outilsNavigateur();
    var morceaux = String(fragment || "").replace(/^#/, "").split(".");
    if (morceaux.length !== 2 || !morceaux[0] || !morceaux[1]) return Promise.resolve({ etat: "illisible" });
    var z, sig;
    try {
      z = deB64(morceaux[0]);
      sig = deB64(morceaux[1]);
    } catch (e) {
      return Promise.resolve({ etat: "illisible" });
    }
    var charge;
    return Promise.resolve()
      .then(function () {
        return outils.inflerRaw(z);
      })
      .then(function (brut) {
        charge = JSON.parse(new TextDecoder().decode(brut));
        if (!charge || charge.v !== 1 || typeof charge.k !== "string") throw new Error("format");
      })
      .then(
        function () {
          var pub = deB64(charge.k);
          if (!outils.subtle) return { etat: "nonPrisEnCharge", charge: charge };
          return outils.subtle
            .importKey("raw", pub, { name: "Ed25519" }, false, ["verify"])
            .then(function (cle) {
              return outils.subtle.verify({ name: "Ed25519" }, cle, sig, z);
            })
            .then(
              function (ok) {
                return empreinte(outils.subtle, pub).then(function (emp) {
                  return { etat: ok ? "valide" : "invalide", charge: charge, empreinte: emp };
                });
              },
              function () {
                return { etat: "nonPrisEnCharge", charge: charge };
              },
            );
        },
        function () {
          return { etat: "illisible" };
        },
      );
  }

  // -------------------------------------------------------------------------
  // Textes (relecture native ja/ko/de à faire : voir STATUS.md de l'app)

  var T = {
    en: {
      avert: "Student's own statement. A valid signature means the document has not been changed since it was issued; it does not prove the hours, the identity or the right to work. Check with the immigration authority.",
      valide: "Signature valid: unchanged since issue",
      invalide: "Signature NOT valid: the statement was changed or damaged",
      illisible: "This link cannot be read. Ask the student to show the QR code again.",
      nonPrisEnCharge: "This browser cannot check ed25519 signatures. Open the link in a recent browser.",
      vide: "No statement in this link.",
      cle: "Device key fingerprint (same for every statement from this phone)",
      prenom: "First name", periode: "Period", regle: "Rule used", emise: "Issued", vieille: "Issued more than 7 days ago",
      jour: "Day", employeur: "Employer", heures: "Hours", semaine: "Week of", total: "Total",
      pire: "Busiest window", seuil: "Limit used", origineS: "from the source checked by the app", origineU: "entered by the student", origineN: "no limit (raw count)",
      employeurMasque: "Employer", sansLimite: "no limit (break)", jours: "days", heuresU: "h",
      lien: "Official page", pied: "This page stores nothing and sends nothing: the statement is in the link itself. Hourfence is not affiliated with any government, school or employer.",
    },
    ja: {
      avert: "これは学生本人の申告です。署名が有効であることは発行後に改変されていないことを示すだけで、勤務時間・本人確認・就労資格を証明するものではありません。出入国在留管理庁にご確認ください。",
      valide: "署名は有効です（発行後の改変なし）",
      invalide: "署名が無効です（改変または破損があります）",
      illisible: "このリンクは読み取れません。学生にQRコードをもう一度表示してもらってください。",
      nonPrisEnCharge: "このブラウザはed25519署名を確認できません。最新のブラウザで開いてください。",
      vide: "このリンクには申告が含まれていません。",
      cle: "端末キーの指紋（この端末の申告ではすべて同じ）",
      prenom: "名前", periode: "期間", regle: "適用ルール", emise: "発行日時", vieille: "発行から7日以上経過",
      jour: "日付", employeur: "勤務先", heures: "時間", semaine: "週の開始日", total: "合計",
      pire: "最も多い期間", seuil: "上限", origineS: "アプリが確認した出典による", origineU: "学生が入力", origineN: "上限なし（集計のみ）",
      employeurMasque: "勤務先", sansLimite: "上限なし（休暇中）", jours: "日", heuresU: "時間",
      lien: "公式ページ", pied: "このページは何も保存・送信しません。申告はリンク自体に含まれています。Hourfenceは政府・学校・雇用主とは関係ありません。",
    },
    ko: {
      avert: "학생 본인의 신고입니다. 서명이 유효하다는 것은 발급 후 변경되지 않았다는 뜻일 뿐이며, 근무 시간·신원·취업 자격을 증명하지 않습니다. 출입국·외국인관서에 확인하십시오.",
      valide: "서명 유효: 발급 후 변경 없음",
      invalide: "서명 무효: 신고 내용이 변경되었거나 손상되었습니다",
      illisible: "이 링크를 읽을 수 없습니다. 학생에게 QR 코드를 다시 보여 달라고 하십시오.",
      nonPrisEnCharge: "이 브라우저는 ed25519 서명을 확인할 수 없습니다. 최신 브라우저에서 여십시오.",
      vide: "이 링크에는 신고 내용이 없습니다.",
      cle: "기기 키 지문(이 휴대폰의 모든 신고에서 동일)",
      prenom: "이름", periode: "기간", regle: "적용 규정", emise: "발급", vieille: "발급 후 7일 이상 지남",
      jour: "날짜", employeur: "근무처", heures: "시간", semaine: "주 시작일", total: "합계",
      pire: "가장 많은 기간", seuil: "적용 한도", origineS: "앱이 확인한 출처 기준", origineU: "학생이 입력", origineN: "한도 없음(단순 합계)",
      employeurMasque: "근무처", sansLimite: "한도 없음(방학)", jours: "일", heuresU: "시간",
      lien: "공식 페이지", pied: "이 페이지는 아무것도 저장하거나 전송하지 않습니다. 신고 내용은 링크 자체에 들어 있습니다. Hourfence는 정부·학교·고용주와 관련이 없습니다.",
    },
    de: {
      avert: "Eigene Erklärung der/des Studierenden. Eine gültige Signatur bedeutet nur, dass das Dokument seit der Ausstellung nicht verändert wurde; sie beweist weder die Stunden noch die Identität noch die Arbeitserlaubnis. Bitte bei der Ausländerbehörde prüfen.",
      valide: "Signatur gültig: seit der Ausstellung unverändert",
      invalide: "Signatur NICHT gültig: Die Erklärung wurde verändert oder beschädigt",
      illisible: "Dieser Link ist nicht lesbar. Bitten Sie die Person, den QR-Code erneut zu zeigen.",
      nonPrisEnCharge: "Dieser Browser kann ed25519-Signaturen nicht prüfen. Bitte einen aktuellen Browser verwenden.",
      vide: "Dieser Link enthält keine Erklärung.",
      cle: "Fingerabdruck des Geräteschlüssels (für alle Erklärungen dieses Telefons gleich)",
      prenom: "Vorname", periode: "Zeitraum", regle: "Angewandte Regel", emise: "Ausgestellt", vieille: "Vor mehr als 7 Tagen ausgestellt",
      jour: "Tag", employeur: "Arbeitgeber", heures: "Stunden", semaine: "Woche ab", total: "Summe",
      pire: "Stärkster Zeitraum", seuil: "Verwendete Grenze", origineS: "laut der von der App geprüften Quelle", origineU: "von der/dem Studierenden eingegeben", origineN: "keine Grenze (nur Zählung)",
      employeurMasque: "Arbeitgeber", sansLimite: "keine Grenze (Ferien)", jours: "Tage", heuresU: "Std.",
      lien: "Offizielle Seite", pied: "Diese Seite speichert und sendet nichts: Die Erklärung steckt im Link selbst. Hourfence ist mit keiner Behörde, Hochschule oder Firma verbunden.",
    },
  };

  /** Lien officiel par règle (même table que l'app, donnees/regles.ts). */
  var LIENS = {
    "JP-ryugaku": "https://www.moj.go.jp/isa/applications/resources/nyuukokukanri07_00159.html",
    "KR-D2-D4": "https://www.hikorea.go.kr",
    "DE-140-tage": "https://stadt.muenchen.de/infos/studium-arbeiten-aufenthaltsrecht.html",
    "GB-student": "https://www.gov.uk/guidance/immigration-rules/immigration-rules-appendix-student",
    "CA-off-campus": "https://www.canada.ca/en/immigration-refugees-citizenship/services/study-canada/work/work-off-campus.html",
    "AU-500": "https://www.studyaustralia.gov.au/en/plan-your-move/your-guide-to-visas/student-visa-subclass-500",
    "IE-stamp2": "https://home-affairs.ec.europa.eu/policies/migration-and-asylum/eu-immigration-portal/student-ireland_en",
    "NZ-student": "https://www.immigration.govt.nz/study/study-visas/working-on-a-student-visa/",
  };

  function langueNavigateur() {
    var l = ((navigator.languages && navigator.languages[0]) || navigator.language || "en").slice(0, 2);
    return T[l] ? l : "en";
  }

  function el(tag, cls, texte) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (texte != null) e.textContent = texte;
    return e;
  }

  function ajouterJours(cle, n) {
    var p = cle.split("-");
    var d = new Date(Date.UTC(+p[0], +p[1] - 1, +p[2] + n));
    return d.toISOString().slice(0, 10); // audit-ok: calcul de date civile tout en UTC, aucun « aujourd'hui »
  }

  function afficher(r, lang) {
    var t = T[lang];
    document.documentElement.lang = lang;
    var nf = new Intl.NumberFormat(lang, { maximumFractionDigits: 2 });
    var df = new Intl.DateTimeFormat(lang, { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
    var jour = function (cle) {
      var p = cle.split("-");
      return df.format(new Date(Date.UTC(+p[0], +p[1] - 1, +p[2])));
    };
    var h = function (min) {
      return nf.format(Math.round((min / 60) * 100) / 100) + " " + t.heuresU;
    };
    document.getElementById("avertissement").textContent = t.avert;
    document.getElementById("pied").textContent = t.pied;
    var res = document.getElementById("resultat");
    var det = document.getElementById("detail");
    res.textContent = "";
    det.textContent = "";
    det.className = "carte cache";
    if (!r) {
      res.appendChild(el("p", "etat", t.vide));
      return;
    }
    res.appendChild(el("p", "etat " + (r.etat === "valide" ? "valide" : "invalide"), t[r.etat]));
    if (!r.charge || r.etat === "illisible") return;
    var c = r.charge;
    if (r.empreinte) {
      res.appendChild(el("div", "pied", t.cle));
      res.appendChild(el("div", "empreinte", r.empreinte));
    }
    det.className = "carte";
    var info = el("table");
    var ligne = function (a, b, cls) {
      var tr = el("tr");
      tr.appendChild(el("th", null, a));
      tr.appendChild(el("td", cls || null, b));
      info.appendChild(tr);
    };
    if (c.n) ligne(t.prenom, c.n);
    ligne(t.periode, jour(c.p[0]) + " – " + jour(c.p[1]));
    ligne(t.regle, c.r + " (v" + c.rv + ", " + c.b + ")");
    var emise = c.t.replace("T", " ");
    var age = (Date.now() - Date.parse(c.t.slice(0, 10) + "T00:00:00Z")) / 86400000;
    ligne(t.emise, emise + (age > 7 ? " — " + t.vieille : ""), age > 7 ? "orange" : null);
    var unite = c.u === "j" ? function (v) { return nf.format(v) + " " + t.jours; } : h;
    var lim = c.l == null ? t.origineN : (c.u === "j" ? nf.format(c.l) + " " + t.jours : nf.format(c.l) + " " + t.heuresU) + " — " + (c.o === "u" ? t.origineU : t.origineS);
    ligne(t.seuil, lim);
    var w = c.w;
    ligne(t.pire, jour(w[0]) + " – " + jour(w[1]) + " : " + unite(w[2]) + (w[3] == null ? "" : " / " + unite(w[3])));
    det.appendChild(info);

    var nom = function (i) {
      return c.m ? t.employeurMasque + " " + c.e[i] : c.e[i];
    };
    var tab = el("table");
    var entete = el("tr");
    if (c.d) {
      [t.jour, t.employeur, t.heures].forEach(function (x) { entete.appendChild(el("th", null, x)); });
      tab.appendChild(entete);
      var total = 0;
      c.d.forEach(function (x) {
        total += x[2];
        var tr = el("tr");
        tr.appendChild(el("td", null, jour(ajouterJours(c.p[0], x[0]))));
        tr.appendChild(el("td", null, nom(x[1])));
        tr.appendChild(el("td", "n", h(x[2])));
        tab.appendChild(tr);
      });
      var tt = el("tr");
      tt.appendChild(el("th", null, t.total));
      tt.appendChild(el("td"));
      tt.appendChild(el("td", "n", h(total)));
      tab.appendChild(tt);
    } else if (c.s) {
      [t.semaine, t.heures].forEach(function (x) { entete.appendChild(el("th", null, x)); });
      tab.appendChild(entete);
      c.s.forEach(function (x) {
        var tr = el("tr");
        tr.appendChild(el("td", null, jour(ajouterJours(c.p[0], x[0] * 7))));
        tr.appendChild(el("td", "n", h(x[1])));
        tab.appendChild(tr);
      });
    }
    det.appendChild(tab);
    if (LIENS[c.r]) {
      var p = el("p");
      var a = el("a", null, t.lien);
      a.href = LIENS[c.r];
      a.rel = "noopener noreferrer";
      p.appendChild(a);
      det.appendChild(p);
    }
  }

  var api = { lire: lire, deB64: deB64, T: T };
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
    return;
  }

  var choix = document.getElementById("langue");
  var lang = langueNavigateur();
  choix.value = lang;
  var dernier = null;
  var frag = location.hash;
  if (!frag || frag.length < 2) {
    afficher(null, lang);
  } else {
    lire(frag).then(function (r) {
      dernier = r;
      afficher(r, choix.value);
    });
  }
  choix.addEventListener("change", function () {
    afficher(dernier, choix.value);
  });
})();
