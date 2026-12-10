/** IOC Defender: the arrows fly the ship, space fires, x fires the special weapon. */
import * as lcd from './lcd.mjs';

export const TICK = 0.06; // seconds per frame
export const TOP = 6;
export const H = 36; // pixels: the status bar, then the playfield under it
export const LIVES = 3;
export const MAX_LIVES = 5;
export const STEP = 2; // pixels per key press; a held key repeats
export const SHOTS = 4;
export const COOLDOWN = 4; // the ship's shots in flight at once; frames between two
export const BLINK = 40; // frames the ship cannot be hit after a hit
export const BANNER = 40; // frames "Level n" shows before the wave comes
export const DROP_EVERY = 6; // kills between two pick-ups
export const WEAPONS = { missile: 3, laser: 2, bomb: 2 }; // what a pick-up gives
export const BEAM = 8;
export const FUSE = 18;
export const BLAST = [14, 10]; // frames a laser lasts; frames to a bomb going off; its reach
const GROUND = 0.5; // pixels the ground scrolls per frame; it is scenery, nothing hits it

export const SHIP = [
    '###........',
    '.####......',
    '..######...',
    '.##########',
    '..######...',
    '.####......',
    '###........',
];
export const SHOT = ['###'];
export const ENEMY_SHOT = ['##'];
export const MISSILE = ['##..', '####', '##..'];
export const BOMB = ['.##.', '####', '####', '.##.'];
export const BOOM = ['#...#', '.#.#.', '..#..', '.#.#.', '#...#'];
export const BIG_BOOM = ['#...#...#', '.#..#..#.', '..#.#.#..', '...###...', '#########', '...###...', '..#.#.#..',
    '.#..#..#.', '#...#...#'];
export const HEART = ['##.##', '#####', '.###.', '..#..'];
export const ROCKS = [
    ['.###.', '#...#', '#...#', '#..#.', '.##..'],
    ['..###..', '.#...#.', '#.....#', '.#...#.', '..###..'],
    ['...####....', '.##....##..', '#........##', '#.........#', '.##.....##.', '...#####...'],
];
export const BOX = ['#######'].concat(Array(5).fill('#.....#'), ['#######']);
export const ICONS = {
    missile: ['#....', '####.', '#####', '####.', '#....'],
    laser: ['#....', '#####', '#....', '#####', '#....'],
    bomb: ['.###.', '#####', '##.##', '#####', '.###.'],
    heart: HEART.concat(['.....']),
};
export const DIGITS = [
    ['###', '#.#', '#.#', '#.#', '###'], ['.#.', '##.', '.#.', '.#.', '###'], ['###', '..#', '###', '#..', '###'],
    ['###', '..#', '###', '..#', '###'], ['#.#', '#.#', '###', '..#', '..#'], ['###', '#..', '###', '..#', '###'],
    ['###', '#..', '###', '#.#', '###'], ['###', '..#', '..#', '..#', '..#'], ['###', '#.#', '###', '#.#', '###'],
    ['###', '#.#', '###', '..#', '###'],
];
export const KINDS = { // sprite, hit points, points
    bug: [['#.##.#', '.####.', '######', '.####.', '#.##.#'], 1, 5],
    dropper: [['.#####.', '##.#.##', '#######', '.#####.', '..#.#..'], 1, 10],
    phish: [['..###..#', '.#####.#', '#.######', '.#####.#', '..###..#'], 2, 15],
};
export const BOSSES = { // sprite, hit points; one boss closes each level, in this order
    botnet: [[
        '##..........##',
        '###........###',
        '.##..####..##.',
        '...########...',
        '..##########..',
        '..###.##.###..',
        '..##########..',
        '...########...',
        '.##..####..##.',
        '###........###',
        '##..........##',
    ], 15],
    worm: [[
        '..###..............',
        '.#####.......##....',
        '##.####.....####...',
        '#######.###.####.#.',
        '....########.##.###',
        '############.....#.',
        '.#####.#####.......',
        '........###........',
    ], 20],
    ransomware: [[
        '....######....',
        '...########...',
        '..###....###..',
        '..##......##..',
        '..##......##..',
        '##############',
        '##############',
        '######..######',
        '######..######',
        '#######.######',
        '##############',
        '.############.',
    ], 25],
    apt: [[
        '.....####.....',
        '...########...',
        '..##......##..',
        '.##..####..##.',
        '##..##..##..##',
        '#..##.##.##..#',
        '#..#.####.#..#',
        '#..##.##.##..#',
        '##..##..##..##',
        '.##..####..##.',
        '..##......##..',
        '...########...',
        '.....####.....',
    ], 30],
};
export const BOSS_ORDER = Object.keys(BOSSES);
const WEAPON_KINDS = Object.keys(WEAPONS);

export function enemy(kind, x, y, hp) {
    return { kind: kind, x: x, y: y, hp: hp, age: 0, t: 0 }; // t: a boss's frames since it took up its place
}

function isBoss(e) {
    return Object.prototype.hasOwnProperty.call(BOSSES, e.kind);
}

function clamp(v, lo, hi) {
    return Math.min(Math.max(v, lo), hi);
}

function repeat(item, n) {
    return n > 0 ? Array(n).fill(item) : [];
}

export class Game {
    constructor(rng) {
        this.title = 'IOC Defender';
        this.height = TOP + H;
        this.rng = rng || lcd.makeRng();
        this.x = 4;
        this.y = Math.floor((H - SHIP.length) / 2);
        this.lives = LIVES;
        this.score = 0;
        this.over = false;
        this.weapon = null;
        this.stock = 0;
        this.shots = [];
        this.missiles = [];
        this.bombs = [];
        this.enemyShots = [];
        this.enemies = [];
        this.pickups = [];
        this.booms = [];
        this.cooldown = this.blink = this.beam = this.clock = this.kills = 0;
        // the ground's own, so enemies come as they would without it
        this.land = lcd.makeRng(Math.floor(this.rng.random() * 4294967296));
        this.scroll = 0;
        this.ridge = [];
        this.ridgeFrom = 0;
        this.rocks = [];
        this.ground();
        this.start(1);
    }

    start(level) {
        this.level = level;
        this.waiting = 10 + 4 * level;
        this.banner = BANNER;
    }

    get notice() {
        return this.banner ? 'Level ' + this.level : null;
    }

    move(dx, dy) {
        this.x = clamp(this.x + dx * STEP, 0, Math.floor(lcd.WIDTH / 2));
        this.y = clamp(this.y + dy * STEP, 0, H - SHIP.length);
    }

    fire() {
        if (!this.cooldown && this.shots.length < SHOTS) {
            this.shots.push([this.x + SHIP[0].length, this.y + 3]);
            this.cooldown = COOLDOWN;
        }
    }

    special() {
        if (!this.stock || this.cooldown || this.beam) {
            return;
        }
        this.stock--;
        this.cooldown = 2 * COOLDOWN;
        const x = this.x + SHIP[0].length;
        const y = this.y + 3;
        if (this.weapon === 'missile') {
            this.missiles.push([x, y - 1]);
        } else if (this.weapon === 'laser') {
            this.beam = BEAM;
        } else {
            this.bombs.push([x, y - 2, FUSE]);
        }
    }

    step() {
        this.clock++;
        this.scroll += GROUND;
        this.ground();
        this.cooldown = Math.max(this.cooldown - 1, 0);
        this.blink = Math.max(this.blink - 1, 0);
        this.banner = Math.max(this.banner - 1, 0);
        this.spawn();
        this.shots.forEach(function (s) { s[0] += 3; });
        this.missiles.forEach(function (m) { m[0] += 4; });
        this.bombs.forEach(function (b) {
            b[0] += 2;
            b[2] -= 1;
        });
        this.enemyShots.forEach(function (s) {
            s[0] += s[2];
            s[1] += s[3];
        });
        this.pickups.forEach(function (p) { p[0] -= 0.5; });
        this.enemies.forEach(this.fly, this);
        this.booms = this.booms.filter(function (b) { return b[2] > 1; }).map(function (b) {
            return [b[0], b[1], b[2] - 1, b[3]];
        });
        this.collide();
        this.shots = this.shots.filter(function (s) { return s[0] < lcd.WIDTH; });
        this.missiles = this.missiles.filter(function (m) { return m[0] < lcd.WIDTH; });
        this.bombs = this.bombs.filter(function (b) { return b[2] >= 0; });
        this.enemyShots = this.enemyShots.filter(function (s) { return s[0] > -3 && s[1] > -1 && s[1] < H; });
        this.pickups = this.pickups.filter(function (p) { return p[0] > -BOX[0].length; });
        this.enemies = this.enemies.filter(function (e) { return e.hp > 0 && e.x > -sprite(e)[0].length; });
    }

    /**
     * Lay the ground out to the right edge of the screen: hills along the
     * bottom (`ridge` holds their height per column), rocks above them.
     */
    ground() {
        const left = Math.floor(this.scroll);
        while (this.ridgeFrom + this.ridge.length < left + lcd.WIDTH) {
            const x = this.ridgeFrom + this.ridge.length;
            const flat = this.land.randrange(4, 16);
            if (this.land.random() < 0.6) {
                const rock = this.land.choice(ROCKS);
                const rx = x + this.land.randrange(flat);
                this.rocks.push([rx, this.land.randrange(H - 15, H - 6 - rock.length), rock]);
            }
            const rise = this.land.randrange(2, 7);
            const top = this.land.randrange(6);
            for (let i = 0; i < flat; i++) {
                this.ridge.push(0);
            }
            for (let i = 1; i <= rise; i++) {
                this.ridge.push(i);
            }
            for (let i = 0; i < top; i++) {
                this.ridge.push(rise);
            }
            for (let i = rise; i > 0; i--) {
                this.ridge.push(i);
            }
        }
        if (left - this.ridgeFrom > 200) {
            this.ridge.splice(0, left - this.ridgeFrom);
            this.ridgeFrom = left;
        }
        this.rocks = this.rocks.filter(function (r) { return r[0] + r[2][0].length > left; });
    }

    spawn() {
        if (this.banner) {
            return;
        }
        if (this.waiting && this.clock % Math.max(8, 26 - 2 * this.level) === 0) {
            this.waiting--;
            const pool = repeat('bug', 3).concat(repeat('dropper', Math.min(this.level, 3)),
                repeat('phish', Math.min(this.level - 1, 3)));
            const kind = this.rng.choice(pool);
            const look = KINDS[kind][0];
            this.enemies.push(enemy(kind, lcd.WIDTH, this.rng.randrange(2, H - look.length - 2), KINDS[kind][1]));
        } else if (!this.waiting && !this.enemies.length) {
            const kind = BOSS_ORDER[(this.level - 1) % BOSS_ORDER.length];
            const look = BOSSES[kind][0];
            const hp = BOSSES[kind][1] + 10 * Math.floor((this.level - 1) / BOSS_ORDER.length);
            this.enemies.push(enemy(kind, lcd.WIDTH, (H - look.length) / 2, hp));
        }
    }

    fly(e) {
        e.age++;
        if (isBoss(e)) {
            this.flyBoss(e);
            return;
        }
        const speed = 0.5 + 0.1 * Math.min(this.level, 6);
        if (e.kind === 'bug') {
            e.x -= speed;
            e.y += Math.cos(e.age / 5) * 0.8; // weaves about the line it came in on
        } else if (e.kind === 'dropper') {
            e.x -= speed * 1.2;
            if (e.age % 45 === 20 && e.x < lcd.WIDTH - 7) {
                this.enemyShots.push([e.x, e.y + 2, -2, 0]);
            }
        } else {
            e.x -= speed * 0.8;
            e.y += clamp(this.y - e.y, -0.3, 0.3);
        }
    }

    flyBoss(e) {
        const look = sprite(e);
        const w = look[0].length;
        const h = look.length;
        const home = lcd.WIDTH - w - 2;
        const span = H - h;
        if (e.x > home) {
            e.x = Math.max(e.x - 0.5, home);
            return;
        }
        e.t++;
        const t = e.t;
        const middle = e.y + h / 2;
        if (e.kind === 'botnet') {
            e.y = span / 2 * (1 + Math.sin(t / 25));
            if (t % 30 === 0) {
                [-0.4, 0, 0.4].forEach(function (dy) { this.enemyShots.push([e.x, middle, -2, dy]); }, this);
            }
        } else if (e.kind === 'worm') {
            e.x = home - 4 * (1 - Math.cos(t / 30));
            e.y = span / 2 * (1 + Math.sin(t / 18));
            if (t % 24 === 0) {
                const frames = Math.max((e.x - this.x) / 2, 1);
                const dy = clamp((this.y + 3 - middle) / frames, -1, 1);
                this.enemyShots.push([e.x, middle, -2, dy]);
            }
        } else if (e.kind === 'ransomware') {
            e.y = Math.abs(((t + span / 2) % (2 * span)) - span); // sweeps from edge to edge
            if (t % 45 === 0) {
                const gap = this.rng.randrange(6);
                for (let k = 0; k < 6; k++) {
                    if (k !== gap) {
                        this.enemyShots.push([e.x, 2 + 6 * k, -1.5, 0]);
                    }
                }
            }
        } else {
            if (t % 50 === 0) {
                e.y = this.rng.randrange(0, span);
            }
            if (t % 12 === 0 && t % 50 > 10) {
                this.enemyShots.push([e.x, middle, -3, 0]);
            }
        }
    }

    collide() {
        this.shots.forEach(function (s) {
            const e = this.struck([s[0], s[1], 3, 1]);
            if (e) {
                s[0] = lcd.WIDTH; // spent
                this.damage(e, 1);
            }
        }, this);
        this.missiles.forEach(function (m) {
            const e = this.struck([m[0], m[1], 4, 3]);
            if (e) {
                m[0] = lcd.WIDTH;
                this.damage(e, 5);
            }
        }, this);
        this.bombs.forEach(function (b) {
            if (b[2] <= 0 || b[0] >= lcd.WIDTH - 6 || this.struck([b[0], b[1], 4, 4])) {
                b[2] = -1; // gone off
                this.blast(b[0] + 2, b[1] + 2);
            }
        }, this);
        if (this.beam) {
            const beam = [this.x + SHIP[0].length, this.y + 3, lcd.WIDTH, 1];
            this.enemies.forEach(function (e) {
                if (e.hp > 0 && hit(beam, box(e))) {
                    this.damage(e, 1);
                }
            }, this);
            this.enemyShots = this.enemyShots.filter(function (s) { return !hit(beam, [s[0], s[1], 2, 1]); });
            this.beam--;
        }
        this.pickups.forEach(function (p) {
            if (hit(this.hull(), [p[0], p[1], BOX[0].length, BOX.length])) {
                p[0] = -BOX[0].length; // taken
                this.collect(p[2]);
            }
        }, this);
        if (this.blink || this.over) {
            return;
        }
        const e = this.struck(this.hull());
        if (e) {
            if (!isBoss(e)) {
                e.hp = 0; // gone, but not shot down: no points
                this.booms.push(boom(e));
            }
            this.hit();
            return;
        }
        for (const s of this.enemyShots) {
            if (hit(this.hull(), [s[0], s[1], 2, 1])) {
                s[0] = -10; // spent
                this.hit();
                return;
            }
        }
    }

    /** What a hit counts on: the ship without the tips of its fins. */
    hull() {
        return [this.x + 2, this.y + 1, SHIP[0].length - 2, SHIP.length - 2];
    }

    struck(area) {
        return this.enemies.find(function (e) { return e.hp > 0 && hit(area, box(e)); }) || null;
    }

    damage(e, points) {
        e.hp = Math.max(e.hp - points, 0);
        if (!e.hp) {
            this.destroyed(e);
        }
    }

    blast(x, y) {
        const area = [x - BLAST[0], y - BLAST[1], 2 * BLAST[0], 2 * BLAST[1]];
        this.booms.push([x - 4, y - 4, 6, BIG_BOOM]);
        this.enemies.forEach(function (e) {
            if (e.hp > 0 && hit(area, box(e))) {
                this.damage(e, 4);
            }
        }, this);
        this.enemyShots = this.enemyShots.filter(function (s) { return !hit(area, [s[0], s[1], 2, 1]); });
    }

    destroyed(e) {
        this.booms.push(boom(e));
        const look = sprite(e);
        const middle = [e.x + look[0].length / 2, e.y + look.length / 2];
        if (isBoss(e)) {
            this.score += 50 * this.level;
            this.enemyShots = [];
            this.drop(middle, this.lives < MAX_LIVES ? 'heart' : this.rng.choice(WEAPON_KINDS));
            this.start(this.level + 1);
            return;
        }
        this.score += KINDS[e.kind][2];
        this.kills++;
        if (this.kills % DROP_EVERY === 0) {
            const heart = this.lives < MAX_LIVES && this.rng.random() < 0.25;
            this.drop(middle, heart ? 'heart' : this.rng.choice(WEAPON_KINDS));
        }
    }

    drop(middle, kind) {
        this.pickups.push([middle[0] - 3, clamp(middle[1] - 3, 0, H - BOX.length), kind]);
    }

    collect(kind) {
        if (kind === 'heart') {
            this.lives = Math.min(this.lives + 1, MAX_LIVES);
        } else if (kind === this.weapon) {
            this.stock = Math.min(this.stock + WEAPONS[kind], 99);
        } else {
            this.weapon = kind;
            this.stock = WEAPONS[kind];
        }
    }

    hit() {
        this.lives--;
        this.booms.push([this.x + 3, this.y + 1, 6, BOOM]);
        this.blink = BLINK;
        this.over = this.lives <= 0;
    }

    drawGround(screen) {
        const left = Math.floor(this.scroll);
        for (let x = 0; x < lcd.WIDTH; x++) {
            const height = this.ridge[left + x - this.ridgeFrom];
            if (height) {
                screen.fill(x, TOP + H - height, 1, 1);
            }
        }
        this.rocks.forEach(function (r) { screen.draw(r[0] - left, TOP + r[1], r[2]); });
    }

    draw(screen) {
        this.drawGround(screen);
        for (let i = 0; i < this.lives; i++) {
            screen.draw(1 + 6 * i, 0, HEART);
        }
        if (this.weapon) {
            screen.draw(33, 0, ICONS[this.weapon]);
            number(screen, 40, String(this.stock).padStart(2, '0'));
        }
        number(screen, lcd.WIDTH - 20, String(this.score % 100000).padStart(5, '0'));

        function put(x, y, look) {
            screen.draw(Math.round(x), TOP + Math.round(y), look);
        }
        if (!this.over && Math.floor(this.blink / 3) % 2 === 0) {
            put(this.x, this.y, SHIP);
        }
        if (this.beam) {
            screen.fill(this.x + SHIP[0].length, TOP + this.y + 3, lcd.WIDTH, 1);
        }
        this.shots.forEach(function (s) { put(s[0], s[1], SHOT); });
        this.missiles.forEach(function (m) { put(m[0], m[1], MISSILE); });
        this.bombs.forEach(function (b) { put(b[0], b[1], BOMB); });
        this.enemyShots.forEach(function (s) { put(s[0], s[1], ENEMY_SHOT); });
        this.pickups.forEach(function (p) {
            put(p[0], p[1], BOX);
            put(p[0] + 1, p[1] + 1, ICONS[p[2]]);
        });
        this.enemies.forEach(function (e) { put(e.x, e.y, sprite(e)); });
        this.booms.forEach(function (b) { put(b[0], b[1], b[3]); });
    }
}

function number(screen, x, digits) {
    digits.split('').forEach(function (d, i) { screen.draw(x + 4 * i, 0, DIGITS[Number(d)]); });
}

export function sprite(e) {
    return isBoss(e) ? BOSSES[e.kind][0] : KINDS[e.kind][0];
}

function boom(e) {
    const look = sprite(e);
    const b = isBoss(e) ? BIG_BOOM : BOOM;
    return [Math.round(e.x + (look[0].length - b[0].length) / 2), Math.round(e.y + (look.length - b.length) / 2), 6, b];
}

export function box(e) {
    const look = sprite(e);
    return [e.x, e.y, look[0].length, look.length];
}

export function hit(a, b) {
    return a[0] < b[0] + b[2] && b[0] < a[0] + a[2] && a[1] < b[1] + b[3] && b[1] < a[1] + a[3];
}

export function play(host, opts) {
    const moves = { ArrowUp: [0, -1], ArrowDown: [0, 1], ArrowLeft: [-1, 0], ArrowRight: [1, 0] };
    const keys = {
        ' ': function (game) { game.fire(); },
        x: function (game) { game.special(); },
        X: function (game) { game.special(); },
    };
    Object.keys(moves).forEach(function (key) {
        keys[key] = function (game) { game.move(moves[key][0], moves[key][1]); };
    });
    return lcd.play(host, Object.assign({
        newGame: function () { return new Game(); },
        keys: keys,
        tick: TICK,
        name: 'iocdefender',
        help: 'Arrows fly · space fires · x fires the special weapon',
    }, opts));
}
