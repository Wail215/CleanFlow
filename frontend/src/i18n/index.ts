export { LANGS, type Lang, type PageKey, type Dict, type UI } from "./types";
import type { Lang, Dict } from "./types";
import { zh } from "./zh";
import { en } from "./en";
import { ja } from "./ja";
import { zhUI } from "./zh";
import { enUI } from "./en";
import { jaUI } from "./ja";

export const dict: Record<Lang, Dict> = { zh, en, ja };

const uiMap = { zh: zhUI, en: enUI, ja: jaUI };
export const getUI = (lang: Lang) => uiMap[lang];
