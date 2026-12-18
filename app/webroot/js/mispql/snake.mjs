/** Snake: the arrows steer, the edges wrap. */
import * as lcd from './lcd.mjs';

export const WIDTH = 19;
export const HEIGHT = 9; // cells
const CELL = 4;
const MARGIN = 2; // pixels: the field and its border fill the screen
export const TICK = 0.12; // seconds per move
export const FOOD_POINTS = 5;
export const BONUS_EVERY = 5; // foods
export const BONUS_TICKS = 30; // moves a bonus stays; what is left is what it scores
export const UP = [0, -1];
export const DOWN = [0, 1];
export const LEFT = [-1, 0];
export const RIGHT = [1, 0];

export const FOOD = ['....', '.##.', '.##.', '....'];
export const HEAD = ['.##.', '##.#', '###.', '.##.']; // facing right
export const BONUSES = [
    ['.#....#.', '..####..', '########', '.#.##.#.'],
    ['.##.....', '#..#####', '.##..#.#', '........'],
    ['########', '##....##', '#.#..#.#', '########'],
];

function same(a, b) {
    return !!a && !!b && a[0] === b[0] && a[1] === b[1];
}

function has(cells, cell) {
    return cells.some(function (c) { return same(c, cell); });
}

export class Game {
    constructor(rng) {
        this.title = 'Snake';
        this.notice = null;
        this.rng = rng || lcd.makeRng();
        this.snake = []; // head first
        for (let x = 6; x > 1; x--) {
            this.snake.push([x, Math.floor(HEIGHT / 2)]);
        }
        this.heading = RIGHT;
        this.turns = [];
        this.grow = this.score = this.eaten = this.bonusLeft = 0;
        this.food = null;
        this.bonus = null; // [[x, y], sprite index], two cells wide
        this.over = false;
        this.food = this.freeCell();
    }

    turn(direction) {
        const last = this.turns.length ? this.turns[this.turns.length - 1] : this.heading;
        if (this.turns.length < 3 && !same(direction, last) && !same(direction, [-last[0], -last[1]])) {
            this.turns.push(direction);
        }
    }

    step() {
        if (this.turns.length) {
            this.heading = this.turns.shift();
        }
        const x = this.snake[0][0];
        const y = this.snake[0][1];
        const head = [lcd.mod(x + this.heading[0], WIDTH), lcd.mod(y + this.heading[1], HEIGHT)];
        // The tail moves on unless the snake is growing.
        if (has(this.grow ? this.snake : this.snake.slice(0, -1), head)) {
            this.over = true;
            return;
        }
        this.snake.unshift(head);
        if (this.grow) {
            this.grow--;
        } else {
            this.snake.pop();
        }
        if (has(this.bonusCells(), head)) {
            this.score += this.bonusLeft;
            this.bonus = null;
        } else if (this.bonus) {
            this.bonusLeft--;
            if (!this.bonusLeft) {
                this.bonus = null;
            }
        }
        if (same(head, this.food)) {
            this.score += FOOD_POINTS;
            this.grow++;
            this.eaten++;
            this.food = this.freeCell();
            if (this.eaten % BONUS_EVERY === 0 && !this.bonus) {
                const spot = this.freeCell(2);
                if (spot) {
                    this.bonus = [spot, this.rng.randrange(BONUSES.length)];
                    this.bonusLeft = BONUS_TICKS;
                }
            }
        }
    }

    bonusCells() {
        if (!this.bonus) {
            return [];
        }
        const at = this.bonus[0];
        return [[at[0], at[1]], [at[0] + 1, at[1]]];
    }

    freeCell(width) {
        width = width || 1;
        const taken = new Set();
        this.snake.concat(this.food ? [this.food] : [], this.bonusCells()).forEach(function (c) {
            taken.add(c[1] * WIDTH + c[0]);
        });
        const free = [];
        for (let y = 0; y < HEIGHT; y++) {
            for (let x = 0; x < WIDTH - width + 1; x++) {
                let clear = true;
                for (let i = 0; i < width; i++) {
                    if (taken.has(y * WIDTH + x + i)) {
                        clear = false;
                    }
                }
                if (clear) {
                    free.push([x, y]);
                }
            }
        }
        return free.length ? this.rng.choice(free) : null;
    }

    status() {
        return [String(this.score).padStart(4, '0'), this.bonus ? String(this.bonusLeft) : ''];
    }

    draw(screen) {
        screen.fill(0, 0, lcd.WIDTH, 1);
        screen.fill(0, lcd.HEIGHT - 1, lcd.WIDTH, 1);
        screen.fill(0, 0, 1, lcd.HEIGHT);
        screen.fill(lcd.WIDTH - 1, 0, 1, lcd.HEIGHT);
        if (this.food) {
            screen.draw(...origin(this.food), FOOD);
        }
        if (this.bonus) {
            screen.draw(...origin(this.bonus[0]), BONUSES[this.bonus[1]]);
        }
        screen.draw(...origin(this.snake[0]), facing(HEAD, this.heading));
        for (let i = 1; i < this.snake.length; i++) {
            const x = this.snake[i][0];
            const y = this.snake[i][1];
            const o = origin(this.snake[i]);
            screen.fill(o[0] + 1, o[1] + 1, 2, 2);
            // join the segment to the ones before and after it, across a wrapped edge too
            [this.snake[i - 1], this.snake[i + 1]].forEach(function (n) {
                if (!n) {
                    return;
                }
                const dx = lcd.mod(n[0] - x + 1, WIDTH) - 1;
                const dy = lcd.mod(n[1] - y + 1, HEIGHT) - 1;
                if (dx) {
                    screen.fill(o[0] + (dx > 0 ? 3 : 0), o[1] + 1, 1, 2);
                } else {
                    screen.fill(o[0] + 1, o[1] + (dy > 0 ? 3 : 0), 2, 1);
                }
            });
        }
    }
}

function origin(cell) {
    return [MARGIN + CELL * cell[0], MARGIN + CELL * cell[1]];
}

/** `sprite` faces right; turn it to face `heading`. */
export function facing(sprite, heading) {
    const columns = sprite[0].split('').map(function (_, x) {
        return sprite.map(function (row) { return row[x]; }).join('');
    });
    if (same(heading, LEFT)) {
        return sprite.map(function (row) { return row.split('').reverse().join(''); });
    }
    if (same(heading, UP)) {
        return columns.reverse();
    }
    if (same(heading, DOWN)) {
        return columns.map(function (c) { return c.split('').reverse().join(''); });
    }
    return sprite;
}

export function play(host, opts) {
    const turns = { ArrowUp: UP, ArrowDown: DOWN, ArrowLeft: LEFT, ArrowRight: RIGHT };
    const keys = {};
    Object.keys(turns).forEach(function (key) {
        keys[key] = function (game) { game.turn(turns[key]); };
    });
    return lcd.play(host, Object.assign({
        newGame: function () { return new Game(); },
        keys: keys,
        tick: TICK,
        name: 'snake',
        help: 'Arrows steer',
    }, opts));
}
