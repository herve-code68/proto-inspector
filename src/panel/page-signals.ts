export interface PageControlSignal {
  readonly label: string;
  readonly color: string;
  readonly disabled?: boolean;
}

export interface PageSignal {
  readonly kind: "possible-cashed-out" | "possible-active" | "possible-pending" | "possible-none" | "unclear";
  readonly label: string;
  readonly evidence: string | null;
}

function rgb(color: string): readonly [number, number, number] | null {
  const match = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/i.exec(color);
  return match ? [Number(match[1]), Number(match[2]), Number(match[3])] : null;
}

function isRed(color: string): boolean {
  const channels = rgb(color);
  return !!channels && channels[0] >= 150 && channels[1] <= 100 && channels[2] <= 100;
}

function isGreen(color: string): boolean {
  const channels = rgb(color);
  return !!channels && channels[0] <= 100 && channels[1] >= 120 && channels[2] <= 100;
}

export function classifyStakeText(
  title: string,
  url: string,
  text: string,
  controls: readonly PageControlSignal[],
): PageSignal {
  const isAviator = /aviator/i.test(`${title} ${url} ${text.slice(0, 2000)}`);
  const cashedOut = /\b(?:cashed\s?out|cashout\s+(?:successful|completed)|(?:successful|completed)\s+cashout|cash\s?out\s+(?:successful|completed))\b/i.exec(text);
  if (cashedOut?.[0]) {
    return { kind: "possible-cashed-out", label: isAviator ? "Aviator: possible cash-out completed" : "Possible cash-out completed", evidence: cashedOut[0] };
  }
  if (isAviator) {
    // The label is the primary signal. Game themes and disabled styling vary;
    // requiring a specific orange shade hid real, visible Cash Out controls.
    const cashout = controls.find((c) => !c.disabled && /cash\s?out|cashout/i.test(c.label));
    if (cashout) return { kind:"possible-active", label:"Aviator: possible active wager", evidence:`${cashout.label} · ${cashout.color}` };
    const relevant = controls.filter((c) => /bet|stake|cash|out|cancel|waiting|\d|[$€£]/i.test(c.label));
    const red = relevant.find((c) => /cancel|waiting for next round/i.test(c.label) && isRed(c.color));
    if (red) return { kind:"possible-pending", label:"Aviator: possible pending wager", evidence:`${red.label} · ${red.color}` };
    const green = relevant.find((c) => /\bBet\b/i.test(c.label) && isGreen(c.color));
    if (green) return { kind:"possible-none", label:"Aviator: possible no wager selected", evidence:`${green.label} · ${green.color}` };
  }
  const active = /\b(?:cash\s?out|cashout|active\s+(?:bet|wager)|(?:bet|wager)\s+(?:placed|accepted|confirmed)|(?:placed|accepted|confirmed)\s+(?:bet|wager))\b/i.exec(text);
  if (active?.[0]) return { kind:"possible-active", label:"Possible active wager signal", evidence:active[0] };
  const none = /\b(?:no\s+(?:active\s+)?(?:bets?|wagers?)|(?:place|start)\s+(?:a\s+)?(?:bet|wager))\b/i.exec(text);
  if (none?.[0]) return { kind:"possible-none", label:"No active wager signal detected", evidence:none[0] };
  return { kind:"unclear", label:"Wager status unclear from page text", evidence:null };
}
