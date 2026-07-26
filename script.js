const weakList = ["password","123456","qwerty","admin","letmein"];

const pwLength = document.getElementById("pwLength");
const pwCount = document.getElementById("pwCount");
const lower = document.getElementById("lower");
const upper = document.getElementById("upper");
const numbers = document.getElementById("numbers");
const symN = document.getElementById("symN");
const symNChars = document.getElementById("symNChars");
const symO = document.getElementById("symO");
const symOChars = document.getElementById("symOChars");
const antiConfuse = document.getElementById("antiConfuse");
const rL = document.getElementById("rL");
const rU = document.getElementById("rU");
const rN = document.getElementById("rN");
const rS = document.getElementById("rS");
const rEdge = document.getElementById("rEdge");
const blacklist = document.getElementById("blacklist");
const out = document.getElementById("out");

// Abhängigkeiten: Wenn Regel angehakt wird, obere Checkbox aktivieren
rL.addEventListener("change", () => { if(rL.checked) lower.checked = true; });
rU.addEventListener("change", () => { if(rU.checked) upper.checked = true; });
rN.addEventListener("change", () => { if(rN.checked) numbers.checked = true; });
rS.addEventListener("change", () => { if(rS.checked) symN.checked = true; });

// --- Sicherer Zufallszahlengenerator ---
// Liefert eine gleichverteilte Zufallszahl in [0, max) ohne Modulo-Bias.
// Reines "% max" auf einer 32-Bit-Zahl bevorzugt leicht kleinere Werte,
// wenn max kein Teiler von 2^32 ist. Bei kleinen Pools (z. B. 26 oder 70
// Zeichen) ist das messbar und macht bestimmte Zeichen minimal
// wahrscheinlicher – für einen Passwortgenerator ein unnötiges Leck.
function secureRandomInt(max) {
    const range = Math.floor(0xFFFFFFFF / max) * max;
    let x;
    do {
        x = crypto.getRandomValues(new Uint32Array(1))[0];
    } while (x >= range);
    return x % max;
}

function randChar(str){
    return str[secureRandomInt(str.length)];
}

// Sicheres Fisher-Yates-Shuffle mit dem CSPRNG.
// Das Original nutzte `array.sort(() => Math.random() - 0.5)`. Zwei Probleme
// damit: Math.random() ist kein kryptographisch sicherer Generator (bei V8
// z. B. aus wenigen Ausgaben rekonstruierbar) und untergräbt damit die
// crypto.getRandomValues()-Zeichenwahl von vorher. Zusätzlich erzeugt diese
// Sortier-Methode keine echte Gleichverteilung aller Permutationen, sondern
// bevorzugt je nach Sortieralgorithmus bestimmte Anordnungen.
function secureShuffle(arr){
    for (let i = arr.length - 1; i > 0; i--) {
        const j = secureRandomInt(i + 1);
        [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
}

function generate(){
    out.innerHTML = "";

    const len = +pwLength.value;
    const cnt = +pwCount.value;

    let pools = {
        lower: lower.checked ? "abcdefghijklmnopqrstuvwxyz" : "",
        upper: upper.checked ? "ABCDEFGHIJKLMNOPQRSTUVWXYZ" : "",
        num: numbers.checked ? "0123456789" : "",
        sym: (symN.checked ? symNChars.value : "") + (symO.checked ? symOChars.value : "")
    };

    // blacklist entfernen
    const ban = blacklist.value;
    for (let k in pools) {
        pools[k] = [...pools[k]].filter(c => !ban.includes(c)).join("");
    }

    // Abschreibsicher
    if (antiConfuse.checked) {
        const antiConfuseChars = "lI0O";
        for (let k in pools) pools[k] = [...pools[k]].filter(c => !antiConfuseChars.includes(c)).join("");
    }

    const allPool = pools.lower + pools.upper + pools.num + pools.sym;
    if (!allPool) return alert("Kein Zeichenvorrat übrig!");

    // Prüfen ob Länge genug für Regeln ist
    const rulesCount = [rL,rU,rN,rS].filter(c => c.checked).length;
    if (len < rulesCount) return alert(`Länge muss mindestens ${rulesCount} sein, um alle Regeln zu erfüllen!`);

    for (let i = 0; i < cnt; i++) {
        const pw = buildPassword(len, pools, allPool);
        render(i + 1, pw, allPool.length);
    }
}

function buildPassword(len, pools, all){
    let pw = [];

    // mind. ein Zeichen jeder Regel
    if (rL.checked && pools.lower) pw.push(randChar(pools.lower));
    if (rU.checked && pools.upper) pw.push(randChar(pools.upper));
    if (rN.checked && pools.num) pw.push(randChar(pools.num));
    if (rS.checked && pools.sym) pw.push(randChar(pools.sym));

    // restliche Länge zufällig aus allen Pools
    while (pw.length < len) {
        pw.push(randChar(all));
    }

    // Mischung (kryptographisch sicher, siehe secureShuffle)
    pw = secureShuffle(pw);

    // rEdge: erster und letzter Buchstabe
    if (rEdge.checked) {
        const letters = pools.lower + pools.upper;
        if (letters.length > 0) {
            pw[0] = randChar(letters);
            pw[pw.length - 1] = randChar(letters);
        }
    }

    return pw.join("");
}

function entropy(len, poolSize) {
    return Math.round(len * Math.log2(poolSize));
}

function strength(pw) {
    let s = 0;
    if (pw.length >= 12) s++;
    if (pw.length >= 20) s++;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) s++;
    if (/[0-9]/.test(pw)) s++;
    if (/[^a-zA-Z0-9]/.test(pw)) s++;
    return Math.min(s,5);
}

function leaked(pw) {
    const low = pw.toLowerCase();
    if (weakList.includes(low)) return true;
    if (/(.)\1{4,}/.test(pw)) return true;
    return false;
}

function render(i, pw, poolSize){
    const lvl = strength(pw);
    const isLeaked = leaked(pw);

    const row = document.createElement("div");
    row.className = "pw-item";

    const idxDiv = document.createElement("div");
    idxDiv.className = "pw-index";
    idxDiv.textContent = `${i}`;

    const pwInput = document.createElement("input");
    pwInput.readOnly = true;
    pwInput.value = pw;

    const meter = document.createElement("div");
    meter.className = "meter";
    for (let s = 1; s <= 5; s++) {
        const seg = document.createElement("span");
        seg.className = "meter-seg" + (s <= lvl ? ` filled lvl-${lvl}` : "");
        meter.appendChild(seg);
    }

    const infoDiv = document.createElement("div");
    infoDiv.className = "small" + (isLeaked ? " leaked" : "");
    infoDiv.textContent = `${entropy(pw.length, poolSize)} Bit${isLeaked ? " ⚠" : ""}`;

    const btn = document.createElement("button");
    btn.className = "copy-btn";
    btn.textContent = "Kopieren";
    btn.onclick = () => {
        navigator.clipboard.writeText(pw);
        btn.textContent = "Kopiert";
        btn.classList.add("copied");
        setTimeout(() => {
            btn.textContent = "Kopieren";
            btn.classList.remove("copied");
        }, 1200);
    };

    row.append(idxDiv, pwInput, meter, infoDiv, btn);
    out.appendChild(row);
}
