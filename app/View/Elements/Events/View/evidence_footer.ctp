<style>
.erf { position: fixed; right: 1rem; bottom: .5rem; width: min(300px, 40vw); z-index: 1020; pointer-events: none; }
.erf svg { display: block; width: 100%; overflow: visible; }
.erf g, .erf ellipse { transform-box: view-box; }
.erf-fly { animation: erf-fly 9s ease-in-out infinite; }
.erf-buzz { animation: erf-buzz .22s linear infinite alternate; }
.erf-wing { transform-origin: 0 -14px; animation: erf-wing .11s linear infinite alternate; }
.erf-arm { transform-origin: 152px 218px; animation: erf-arm 9s ease-in-out infinite; }
.erf-head { transform-origin: 205px 190px; animation: erf-head 9s ease-in-out infinite; }
.erf-eyes { animation: erf-eyes 9s ease-in-out infinite; }
.erf-brows { animation: erf-brows 9s ease-in-out infinite; }
.erf-red { opacity: 0; animation: erf-red 9s linear infinite; }
.erf-puff { opacity: 0; animation: erf-puff 9s ease-out infinite; }
.erf-puff-r { animation-name: erf-puff-r; }
@keyframes erf-fly {
    0%, 100% { transform: translate(62px, 140px); }
    7% { transform: translate(74px, 126px) rotate(6deg); }
    14% { transform: translate(56px, 144px) rotate(-5deg); }
    21% { transform: translate(66px, 134px); }
    25% { transform: translate(52px, 40px) rotate(-14deg); }
    33% { transform: translate(84px, 52px) rotate(8deg); }
    40% { transform: translate(54px, 122px); }
    46% { transform: translate(66px, 138px) rotate(5deg); }
    50% { transform: translate(58px, 36px) rotate(-14deg); }
    61%, 78% { transform: translate(205px, 44px); }
    70% { transform: translate(205px, 44px) rotate(-4deg); }
    88% { transform: translate(112px, 30px) rotate(-8deg); }
}
@keyframes erf-buzz { from { transform: translate(-1px, 1.5px); } to { transform: translate(1px, -1.5px); } }
@keyframes erf-wing { from { transform: scaleY(1); } to { transform: scaleY(.45); } }
@keyframes erf-arm {
    0%, 17%, 37%, 60%, 100% { transform: rotate(22deg); }
    21%, 46% { transform: rotate(34deg); }
    24.5%, 30%, 49.5%, 55% { transform: rotate(-36deg); }
    65%, 71%, 77% { transform: rotate(30deg); }
    68%, 74% { transform: rotate(18deg); }
}
@keyframes erf-head {
    0%, 20%, 34%, 45%, 100% { transform: rotate(0); }
    25%, 50% { transform: rotate(-6deg); }
    57%, 61%, 65% { transform: rotate(-4deg); }
    59%, 63%, 67% { transform: rotate(4deg); }
    72%, 80% { transform: rotate(0); }
}
@keyframes erf-eyes {
    0%, 21%, 40%, 47%, 100% { transform: translate(-3px, 0); }
    26%, 34%, 51% { transform: translate(-3px, -3px); }
    61%, 78% { transform: translate(0, -4px); }
}
@keyframes erf-brows { 0%, 24%, 45%, 100% { transform: none; } 28%, 52%, 80% { transform: translateY(3px); } }
@keyframes erf-red { 0%, 25% { opacity: 0; } 32% { opacity: .25; } 52% { opacity: .35; } 70% { opacity: .65; } 90%, 100% { opacity: 0; } }
@keyframes erf-puff {
    0%, 60% { opacity: 0; transform: none; }
    64% { opacity: .9; }
    76%, 100% { opacity: 0; transform: translate(-24px, -18px); }
}
@keyframes erf-puff-r {
    0%, 60% { opacity: 0; transform: none; }
    64% { opacity: .9; }
    76%, 100% { opacity: 0; transform: translate(24px, -18px); }
}
@media (prefers-reduced-motion: reduce) {
    .erf * { animation: none !important; }
    .erf-fly { transform: translate(62px, 110px); }
    .erf-arm { transform: rotate(22deg); }
}
@media (max-width: 767.98px), print { .erf { display: none; } }
</style>
<div class="erf" aria-hidden="true">
    <svg viewBox="0 0 300 260" focusable="false">
        <path d="M128 262Q132 198 205 192Q278 198 284 262Z" fill="#c62828"/>
        <path d="M197 195h18v67h-18z" fill="#fff"/>
        <path d="M130 247h153l1 15H128z" fill="#222"/>
        <path d="M193 244h26v18h-26z" fill="none" stroke="#f2c230" stroke-width="4"/>
        <g class="erf-head">
            <circle cx="205" cy="144" r="38" fill="#f3c7a8"/>
            <circle class="erf-red" cx="205" cy="144" r="38" fill="#e53935"/>
            <path d="M166 146Q160 212 205 224Q250 212 244 146Q236 166 205 166Q174 166 166 146Z" fill="#fff" stroke="#d5dbe1"/>
            <path d="M166 116Q170 66 214 64Q256 68 262 108Q246 90 236 92L244 116Z" fill="#c62828"/>
            <circle cx="263" cy="112" r="10" fill="#fff" stroke="#d5dbe1"/>
            <rect x="160" y="106" width="90" height="18" rx="9" fill="#fff" stroke="#d5dbe1"/>
            <circle cx="190" cy="146" r="7.5" fill="#fff"/>
            <circle cx="220" cy="146" r="7.5" fill="#fff"/>
            <g class="erf-eyes">
                <circle cx="190" cy="146" r="3.4" fill="#222"/>
                <circle cx="220" cy="146" r="3.4" fill="#222"/>
            </g>
            <path class="erf-brows" d="M177 131L200 140M233 131L210 140" stroke="#fff" stroke-width="7" stroke-linecap="round"/>
            <path d="M194 185Q205 174 216 185" fill="none" stroke="#7b2d26" stroke-width="4" stroke-linecap="round"/>
            <path d="M205 164Q190 160 178 176Q194 180 205 170Q216 180 232 176Q220 160 205 164Z" fill="#fff" stroke="#d5dbe1"/>
            <circle cx="205" cy="158" r="7" fill="#e58e73"/>
        </g>
        <g fill="#c3ccd5">
            <g class="erf-puff"><circle cx="156" cy="140" r="7"/><circle cx="147" cy="135" r="5"/></g>
            <g class="erf-puff erf-puff-r"><circle cx="254" cy="140" r="7"/><circle cx="263" cy="135" r="5"/></g>
        </g>
        <g class="erf-arm">
            <path d="M110 168L78 112" stroke="#b98245" stroke-width="5" stroke-linecap="round"/>
            <g transform="translate(66 91) rotate(-30)">
                <rect x="-17" y="-23" width="34" height="46" rx="6" fill="#43a047" fill-opacity=".85" stroke="#2e7d32" stroke-width="3"/>
                <path d="M-6-21v42M6-21v42M-15-9h30M-15 5h30" stroke="#2e7d32" stroke-width="1.5"/>
            </g>
            <path d="M156 224L122 184" stroke="#c62828" stroke-width="27" stroke-linecap="round"/>
            <path d="M129 176L111 192" stroke="#fff" stroke-width="12" stroke-linecap="round"/>
            <circle cx="109" cy="169" r="12" fill="#2f3b35"/>
        </g>
        <g class="erf-fly">
            <g class="erf-buzz">
                <path d="M-18 16l-8 13M0 19v13M18 16l8 13" stroke="#1d252d" stroke-width="3" stroke-linecap="round"/>
                <g class="erf-wing" fill="#cfe3f3" fill-opacity=".8" stroke="#7f98ab">
                    <ellipse cx="-9" cy="-29" rx="11" ry="21" transform="rotate(-24 -9 -29)"/>
                    <ellipse cx="13" cy="-29" rx="11" ry="21" transform="rotate(24 13 -29)"/>
                </g>
                <ellipse rx="39" ry="21" fill="#36454f" stroke="#8fa3b0" stroke-width="1.5"/>
                <circle cx="-42" cy="-2" r="14" fill="#26323a" stroke="#8fa3b0" stroke-width="1.5"/>
                <circle cx="-48" cy="-6" r="6" fill="#d32f2f"/>
                <circle cx="-37" cy="-9" r="5" fill="#d32f2f"/>
                <text x="4" y="6" text-anchor="middle" font-family="sans-serif" font-size="18" font-weight="700" fill="#fff">Artex</text>
            </g>
        </g>
    </svg>
</div>
