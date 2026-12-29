/*
 * 判定のしくみ（判定ページと作成ツールで共通）
 *
 * - 答えは平文で置かない。「正規化した答え」から鍵を作り、正解メッセージを暗号化して保存する。
 * - 入力された答えで復号できたら正解。復号できなければ不正解。
 *   → ページのソースを見ても、答えも正解メッセージも読めない。
 */
(function (root) {
  "use strict";

  // 表記ゆれ対策：判定前に入力をそろえる
  function normalize(input) {
    let s = String(input || "");
    s = s.normalize("NFKC");              // 全角英数→半角、半角カナ→全角
    s = s.toLowerCase();                  // 大文字小文字を無視
    s = s.replace(/[ァ-ヶ]/g,     // カタカナ→ひらがな
      (c) => String.fromCharCode(c.charCodeAt(0) - 0x60));
    s = s.replace(/[\s\p{P}\p{S}]/gu, ""); // 空白・句読点・記号を無視（長音「ー」は残す）
    return s;
  }

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function b64(buf) {
    let bin = "";
    new Uint8Array(buf).forEach((b) => (bin += String.fromCharCode(b)));
    return btoa(bin);
  }
  function unb64(str) {
    return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
  }

  async function deriveKey(answer, salt, qid, iterations) {
    const base = await crypto.subtle.importKey(
      "raw", enc.encode(normalize(answer)), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt + ":" + qid), iterations },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  // 作成ツール用：答え（複数可）ごとに正解メッセージを暗号化
  // nextId: 正解画面に出す「次の謎」のid（なければリンクなし）。答えと同じく暗号化するので正解した人にしか見えない
  async function sealQuestion(q, salt, iterations, nextId) {
    const variants = [...new Set((q.answers || []).map(normalize).filter(Boolean))];
    if (!variants.length) throw new Error(`謎「${q.id}」に答えがありません`);
    const payload = enc.encode(JSON.stringify(nextId ? { message: q.success || "正解！", next: String(nextId) } : { message: q.success || "正解！" }));
    const locks = [];
    for (const v of variants) {
      const key = await deriveKey(v, salt, q.id, iterations);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, payload);
      locks.push({ iv: b64(iv), ct: b64(ct) });
    }
    // どの錠がどの答えか分からないよう並びをシャッフル
    for (let i = locks.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [locks[i], locks[j]] = [locks[j], locks[i]];
    }
    const out = { id: String(q.id), title: q.title || "", prompt: q.prompt || "", hints: q.hints || [], locks };
    // プルダウン式の問題：steps（行動の欄）は答えではないので平文のまま渡す
    if (Array.isArray(q.steps)) out.steps = q.steps;
    // 牌をタッチで選ぶ問題：tilePick（欄の名前の一覧）も答えではないので平文で渡す
    if (Array.isArray(q.tilePick)) out.tilePick = q.tilePick;
    // 複数の答えを文字で入力する問題：textFields（欄の名前の一覧）
    // 魔法を好きな回数だけ重ねて入力する問題：commands（使える魔法の一覧）
    if (Array.isArray(q.commands)) out.commands = q.commands;
    if (Array.isArray(q.textFields)) out.textFields = q.textFields;
    // 色つきの石碑に面子をはめる問題：meldPick（欄と選択肢）
    if (q.meldPick) out.meldPick = q.meldPick;
    return out;
  }

  // 判定ページ用：正解ならメッセージ、不正解なら null
  async function check(answer, sealed, salt, iterations) {
    if (!normalize(answer)) return null;
    const key = await deriveKey(answer, salt, sealed.id, iterations);
    for (const lock of sealed.locks) {
      try {
        const pt = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: unb64(lock.iv) }, key, unb64(lock.ct));
        return JSON.parse(dec.decode(pt));
      } catch (e) { /* この錠は開かない */ }
    }
    return null;
  }

  root.JudgeCore = { normalize, sealQuestion, check };
})(typeof window !== "undefined" ? window : globalThis);
