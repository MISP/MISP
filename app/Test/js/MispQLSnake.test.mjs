// Unit tests for the MispQL console's Snake game.
//
// Run with:
//   node --test app/Test/js/MispQLSnake.test.mjs

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import * as lcd from '../../webroot/js/mispql/lcd.mjs';
import * as snake from '../../webroot/js/mispql/snake.mjs';
import { Game, LEFT, RIGHT, UP, DOWN } from '../../webroot/js/mispql/snake.mjs';

const CELL = 4;
const MARGIN = 2;

function game(cells, heading = RIGHT, food = [0, 8]) {
  const g = new Game(lcd.makeRng(0));
  g.snake = cells.map((c) => [c[0], c[1]]);
  g.heading = heading;
  g.food = food;
  return g;
}

function holds(cells, cell) {
  return cells.some((c) => c[0] === cell[0] && c[1] === cell[1]);
}

describe('Snake', () => {
  test('moves and wraps', () => {
    const g = game([[snake.WIDTH - 1, 4], [snake.WIDTH - 2, 4]]);
    g.step();
    assert.deepEqual(g.snake, [[0, 4], [snake.WIDTH - 1, 4]]);
  });

  test('wraps vertically too', () => {
    const g = game([[3, 0], [3, 1]], UP);
    g.step();
    assert.deepEqual(g.snake[0], [3, snake.HEIGHT - 1]);
    const h = game([[3, snake.HEIGHT - 1], [3, snake.HEIGHT - 2]], DOWN);
    h.step();
    assert.deepEqual(h.snake[0], [3, 0]);
  });

  test('turns are queued and reversing is ignored', () => {
    const g = game([[5, 4], [4, 4]]);
    for (const direction of [LEFT, UP, LEFT]) {
      g.turn(direction);
    }
    assert.deepEqual(g.turns, [UP, LEFT]);
    g.step();
    g.step();
    assert.deepEqual(g.snake[0], [4, 3]);
  });

  test('food scores and grows', () => {
    const g = game([[5, 4], [4, 4]], RIGHT, [6, 4]);
    g.step();
    assert.equal(g.score, snake.FOOD_POINTS);
    assert.ok(!holds(g.snake, g.food));
    g.step();
    assert.equal(g.snake.length, 3);
  });

  test('biting yourself ends the game but the tail moves away', () => {
    let g = game([[5, 4], [5, 5], [4, 5], [4, 4]], LEFT);
    g.step();
    assert.ok(!g.over);
    g = game([[5, 4], [5, 5], [4, 5], [4, 4], [3, 4]], LEFT);
    g.step();
    assert.ok(g.over);
  });

  test('a creature comes every few foods and leaves', () => {
    const g = game([[5, 4], [4, 4]], RIGHT, [6, 4]);
    g.eaten = snake.BONUS_EVERY - 1;
    g.step();
    assert.ok(g.bonus);
    assert.equal(g.bonusLeft, snake.BONUS_TICKS);
    g.bonus = [[7, 4], 0];
    g.food = [0, 8];
    g.step();
    assert.equal(g.bonus, null);
    assert.equal(g.score, snake.FOOD_POINTS + snake.BONUS_TICKS);
    g.bonus = [[0, 0], 1];
    g.bonusLeft = 2;
    g.step();
    g.step();
    assert.equal(g.bonus, null);
    assert.equal(g.score, snake.FOOD_POINTS + snake.BONUS_TICKS);
  });

  test('the screen fits the lcd', () => {
    assert.equal(snake.WIDTH * CELL + 2 * MARGIN, lcd.WIDTH);
    assert.equal(snake.HEIGHT * CELL + 2 * MARGIN, lcd.HEIGHT);
    const g = game([[0, 0], [snake.WIDTH - 1, 0], [snake.WIDTH - 1, snake.HEIGHT - 1]], RIGHT, [3, 3]);
    g.bonus = [[5, 5], 2];
    g.bonusLeft = 7;
    const screen = new lcd.Screen(g.height);
    g.draw(screen);
    // the border fills the screen's edge
    assert.ok(screen.on(0, 0) && screen.on(lcd.WIDTH - 1, lcd.HEIGHT - 1));
    assert.ok(screen.on(0, lcd.HEIGHT - 1) && screen.on(lcd.WIDTH - 1, 0));
    // the food sits in its cell
    assert.ok(screen.on(MARGIN + CELL * 3 + 1, MARGIN + CELL * 3 + 1));
    assert.deepEqual(g.status(), ['0000', '7']);
  });

  test('status shows the score and the bonus time left', () => {
    const g = game([[5, 4], [4, 4]]);
    g.score = 35;
    assert.deepEqual(g.status(), ['0035', '']);
    g.bonus = [[5, 5], 1];
    g.bonusLeft = 12;
    assert.deepEqual(g.status(), ['0035', '12']);
  });
});
