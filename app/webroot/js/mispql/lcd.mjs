/**
 * A small monochrome screen drawn on a canvas, and the loop that runs a game
 * on it in the console's result panel.
 *
 * A game has step(), draw(screen), over, score and title; it may have
 * height (pixels), notice (a line shown over the screen) and status(),
 * which returns [left, right] for a line of text above the screen.
 */

export const WIDTH = 80;
export const HEIGHT = 40;
const BG = [184, 199, 160];
const FG = [36, 46, 30];
const KEY_PREFIX = 'mispql-console-';

export class Screen {
    constructor(height) {
        this.height = height || HEIGHT;
        this.px = new Uint8Array(WIDTH * this.height);
    }

    fill(x, y, w, h) {
        const x0 = Math.max(x, 0);
        const x1 = Math.min(x + w, WIDTH);
        const y1 = Math.min(y + h, this.height);
        for (let row = Math.max(y, 0); row < y1; row++) {
            for (let col = x0; col < x1; col++) {
                this.px[row * WIDTH + col] = 1;
            }
        }
    }

    /** `sprite` is rows of '#' (on) and '.' (off); what falls outside the screen is cut. */
    draw(x, y, sprite) {
        for (let dy = 0; dy < sprite.length; dy++) {
            const row = y + dy;
            if (row < 0 || row >= this.height) {
                continue;
            }
            const line = sprite[dy];
            for (let dx = 0; dx < line.length; dx++) {
                if (line[dx] === '#' && x + dx >= 0 && x + dx < WIDTH) {
                    this.px[row * WIDTH + x + dx] = 1;
                }
            }
        }
    }

    on(x, y) {
        return this.px[y * WIDTH + x] === 1;
    }
}

/** a mod n, never negative (JS's % keeps the sign of a). */
export function mod(a, n) {
    return ((a % n) + n) % n;
}

/** Seedable random numbers, so tests can replay a game. */
export function makeRng(seed) {
    let s = (seed === undefined ? Math.floor(Math.random() * 4294967296) : seed) >>> 0;
    function random() {
        s = (s + 0x6D2B79F5) >>> 0;
        let t = s;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    }
    return {
        random: random,
        /** randrange(n) is 0..n-1, randrange(a, b) is a..b-1. */
        randrange: function (a, b) {
            if (b === undefined) {
                b = a;
                a = 0;
            }
            return a + Math.floor(random() * (b - a));
        },
        choice: function (list) {
            return list[Math.floor(random() * list.length)];
        },
    };
}

function readHigh(name) {
    try {
        return parseInt(window.localStorage.getItem(KEY_PREFIX + name), 10) || 0;
    } catch (e) {
        return 0;
    }
}

function writeHigh(name, score) {
    try {
        window.localStorage.setItem(KEY_PREFIX + name, String(score));
    } catch (e) {
        // storage refused: the high score lasts as long as the page
    }
}

/**
 * Play games from newGame() in `host` until Esc or q. `keys` maps
 * KeyboardEvent.key values to actions on the game; space starts a new game
 * once one is over. The game pauses while the screen does not have focus.
 * Returns { stop }.
 */
export function play(host, opts) {
    const keys = opts.keys;
    let game = opts.newGame();
    let high = readHigh(opts.name);
    let best = false;
    let stopped = false;
    let shown = null;

    const height = game.height || HEIGHT;
    host.classList.add('mql-game');
    host.style.setProperty('--mql-lcd-bg', 'rgb(' + BG.join(',') + ')');
    host.style.setProperty('--mql-lcd-fg', 'rgb(' + FG.join(',') + ')');
    host.innerHTML = '<div class="wb-result-head"><span class="cq-kind-icon"><i class="fa-solid fa-gamepad"></i></span>' +
        '<h2 class="wb-result-title"></h2><div class="wb-result-meta"></div>' +
        '<div class="wb-result-actions"><button type="button" class="btn btn-sm btn-outline-secondary" data-leave>' +
        '<i class="fa-solid fa-xmark"></i>Leave</button></div></div>' +
        '<div class="mql-game-stage"><div class="mql-lcd">' +
        '<div class="mql-lcd-status" hidden><span></span><span></span></div>' +
        '<canvas tabindex="0"></canvas><div class="mql-lcd-message" hidden></div></div></div>';
    host.querySelector('.wb-result-title').textContent = game.title;
    host.querySelector('.wb-result-meta').textContent = opts.help + ' · Esc leaves';
    const lcd = host.querySelector('.mql-lcd');
    const statusEl = host.querySelector('.mql-lcd-status');
    const messageEl = host.querySelector('.mql-lcd-message');
    const canvas = host.querySelector('canvas');
    canvas.setAttribute('aria-label', game.title);
    canvas.width = WIDTH;
    canvas.height = height;
    statusEl.hidden = typeof game.status !== 'function';
    const ctx = canvas.getContext('2d');
    const image = ctx.createImageData(WIDTH, height);

    function live() {
        return document.activeElement === canvas && !document.hidden && document.hasFocus();
    }

    function paint() {
        const screen = new Screen(height);
        game.draw(screen);
        const data = image.data;
        for (let i = 0; i < screen.px.length; i++) {
            const c = screen.px[i] ? FG : BG;
            data[4 * i] = c[0];
            data[4 * i + 1] = c[1];
            data[4 * i + 2] = c[2];
            data[4 * i + 3] = 255;
        }
        ctx.putImageData(image, 0, 0);
        if (!statusEl.hidden) {
            const status = game.status();
            statusEl.children[0].textContent = status[0];
            statusEl.children[1].textContent = status[1];
        }
        let lines = null;
        if (game.over) {
            lines = ['Game over!', 'Score ' + game.score, best ? 'New high score!' : 'High score ' + high, '',
                'space: again · Esc: leave'];
        } else if (!live()) {
            lines = ['Paused', 'click to play'];
        } else if (game.notice) {
            lines = [game.notice];
        }
        const text = lines ? lines.join('\n') : null;
        if (text !== shown) {
            shown = text;
            messageEl.hidden = !lines;
            messageEl.textContent = text || '';
        }
    }

    function fit() {
        // the screen is WIDTH pixels wide with a 3-pixel border each side (the CSS padding)
        const scale = Math.floor((host.clientWidth - 16) / (WIDTH + 6));
        lcd.style.setProperty('--mql-lcd-scale', String(Math.max(1, Math.min(8, scale))));
    }

    const timer = setInterval(function () {
        if (live() && !game.over) {
            game.step();
            if (game.over && game.score > high) {
                high = game.score;
                best = true;
                writeHigh(opts.name, high);
            }
        }
        paint();
    }, opts.tick * 1000);

    canvas.addEventListener('keydown', function (e) {
        if (e.ctrlKey || e.metaKey || e.altKey) {
            return;
        }
        if (e.key === 'Escape' || e.key === 'q' || e.key === 'Q') {
            e.preventDefault();
            leave();
            return;
        }
        if (e.key === ' ') {
            e.preventDefault();
            if (game.over) {
                game = opts.newGame();
                best = false;
            } else if (keys[' ']) {
                keys[' '](game);
            }
            paint();
            return;
        }
        const action = Object.prototype.hasOwnProperty.call(keys, e.key) ? keys[e.key] : null;
        if (action) {
            e.preventDefault();
            if (!game.over) {
                action(game);
            }
        }
    });
    canvas.addEventListener('blur', paint);
    canvas.addEventListener('focus', paint);
    lcd.addEventListener('click', function () {
        canvas.focus();
    });
    host.querySelector('[data-leave]').addEventListener('click', leave);
    const resize = window.ResizeObserver ? new ResizeObserver(fit) : null;
    if (resize) {
        resize.observe(host);
    }
    fit();
    paint();
    canvas.focus();

    function stop() {
        if (stopped) {
            return;
        }
        stopped = true;
        clearInterval(timer);
        if (resize) {
            resize.disconnect();
        }
    }

    function leave() {
        stop();
        if (opts.onLeave) {
            opts.onLeave();
        }
    }

    return { stop: stop };
}
