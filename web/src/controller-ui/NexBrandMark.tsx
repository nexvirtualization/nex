// SPDX-License-Identifier: AGPL-3.0-only

export type NexBrandMarkProps = {
  size?: number;
  /** Render a royal-blue hexagon with a white "N" for light backgrounds (e.g. login cards). */
  inverted?: boolean;
};

export function NexBrandMark({ size = 26, inverted = false }: NexBrandMarkProps) {
  const hexFill = inverted ? "#4263eb" : "#FFFFFF";
  const letterFill = inverted ? "#FFFFFF" : "#3b5bdb";

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      role="img"
      aria-label="Nex"
      style={{ flexShrink: 0, display: "block" }}
    >
      <path
        d="M30.000 2.536A4 4 0 0 1 34.000 2.536L56.517 15.536A4 4 0 0 1 58.517 19.000L58.517 45.000A4 4 0 0 1 56.517 48.464L34.000 61.464A4 4 0 0 1 30.000 61.464L7.483 48.464A4 4 0 0 1 5.483 45.000L5.483 19.000A4 4 0 0 1 7.483 15.536Z"
        fill={hexFill}
      />
      <path
        d="M22.822 42.5V21.96H27.995L28.11 25.294Q28.379 24.642 28.762 24.106Q29.682 22.726 31.099 22.113Q32.517 21.5 34.203 21.5Q36.426 21.5 37.978 22.458Q39.53 23.416 40.354 25.16Q41.178 26.903 41.178 29.279V42.5H35.43V31.195Q35.43 29.547 35.161 28.398Q34.893 27.248 34.203 26.654Q33.514 26.06 32.287 26.06Q30.486 26.06 29.528 27.382Q28.57 28.704 28.57 31.195V42.5Z"
        fill={letterFill}
      />
    </svg>
  );
}
