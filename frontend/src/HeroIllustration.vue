<template>
  <svg
    class="hero-illustration"
    viewBox="0 0 600 470"
    role="img"
    aria-label="Illustration: Debian and Ubuntu package boxes and a verified installation disc travel through the SUDO mirror rack to a laptop running apt update."
  >
    <g class="illo-line" stroke-width="3" stroke-linejoin="round" stroke-linecap="round">
      <!-- Sky and ground -->
      <rect x="14" y="14" width="572" height="442" rx="10" class="illo-sky" />
      <path d="M14 356h572v90a10 10 0 0 1-10 10H24a10 10 0 0 1-10-10z" class="illo-ground" />
      <circle cx="486" cy="88" r="34" class="illo-sun" />
      <path
        d="M70 104c0-15 13-25 27-21 5-13 23-17 33-6 13-4 25 7 22 20 9 3 9 16-2 17H76c-11-1-14-7-6-10z"
        class="illo-cloud"
      />
      <path
        d="M300 70c0-11 10-18 20-15 4-10 18-12 25-4 10-2 19 6 17 15 7 3 6 13-2 13h-55c-8 0-10-6-5-9z"
        class="illo-cloud"
      />
      <path d="M396 150l6 0M399 147l0 6" class="illo-spark" />
      <path d="M210 120l8 0M214 116l0 8" class="illo-spark" />

      <!-- Cable from the packages into the rack -->
      <path d="M170 262C214 214 282 206 340 214" fill="none" class="illo-cable" />

      <!-- Package boxes -->
      <path d="M86 300h84v58H86z" class="illo-box" />
      <path d="M86 300l18-16h84l-18 16z" class="illo-box-top" />
      <path d="M170 300l18-16v58l-18 16z" class="illo-box-side" />
      <path d="M146 300h14v58h-14z" class="illo-tape" stroke-width="2" />
      <text x="100" y="336" class="illo-label">deb</text>
      <path d="M102 236h60v48h-60z" class="illo-box" />
      <path d="M102 236l14-12h60l-14 12z" class="illo-box-top" />
      <path d="M162 236l14-12v48l-14 12z" class="illo-box-side" />
      <text x="114" y="267" class="illo-label illo-label-small">.deb</text>
      <path d="M196 318h46v40h-46z" class="illo-box" />
      <path d="M196 318l11-9h46l-11 9z" class="illo-box-top" />
      <path d="M242 318l11-9v40l-11 9z" class="illo-box-side" />

      <!-- Verified disc -->
      <circle cx="270" cy="282" r="50" class="illo-disc" />
      <circle cx="270" cy="282" r="31" fill="none" stroke-width="1.5" />
      <path d="M240 254a40 40 0 0 1 22-12" fill="none" class="illo-shine" stroke-width="4" />
      <circle cx="270" cy="282" r="10" class="illo-sky" />
      <circle cx="308" cy="244" r="19" class="illo-badge" />
      <path d="M299 244l6 6 12-12" fill="none" class="illo-check" stroke-width="3.5" />

      <!-- Mirror rack -->
      <path d="M340 150h146v214H340z" class="illo-rack" />
      <path d="M362 124h102v26H362z" class="illo-plate" />
      <text x="413" y="143" class="illo-plate-text">SUDO</text>
      <g v-for="(y, index) in [166, 214, 262, 310]" :key="y">
        <rect x="354" :y="y" width="118" height="38" rx="3" class="illo-unit" stroke-width="2" />
        <circle
          cx="370"
          :cy="y + 19"
          r="5"
          :class="['illo-led', `illo-led-${index}`]"
          stroke-width="2"
        />
        <path :d="`M392 ${y + 13}h62M392 ${y + 19}h62M392 ${y + 25}h44`" stroke-width="2" />
      </g>
      <path d="M350 364v10h18v-10M458 364v10h18v-10" class="illo-rack" />

      <!-- Cable from the rack to the laptop -->
      <path d="M400 374C398 420 370 414 350 428" fill="none" class="illo-cable" />

      <!-- Laptop -->
      <path d="M220 368h124v64H220z" class="illo-screen" />
      <text x="232" y="392" class="illo-terminal">$ apt update</text>
      <text x="232" y="412" class="illo-terminal illo-terminal-ok">Hit:1 InRelease</text>
      <rect x="334" y="403" width="8" height="12" class="illo-cursor" stroke="none" />
      <path d="M204 432h156l-10 12H214z" class="illo-base" />

      <!-- Plant -->
      <path d="M508 322c-14-24-4-44 6-50 2 16 0 34-6 50z" class="illo-leaf" />
      <path d="M514 322c4-26 22-38 34-38-4 18-16 32-34 38z" class="illo-leaf" />
      <path d="M498 322h40l-6 34h-28z" class="illo-pot" />
    </g>
  </svg>
</template>
