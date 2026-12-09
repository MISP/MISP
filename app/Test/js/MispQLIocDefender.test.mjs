// Unit tests for the MispQL console's IOC Defender game.
//
// Run with:
//   node --test app/Test/js/MispQLIocDefender.test.mjs

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import * as lcd from '../../webroot/js/mispql/lcd.mjs';
import * as ioc from '../../webroot/js/mispql/iocdefender.mjs';
import {
  BOSS_ORDER,
  BOSSES,
  DROP_EVERY,
  H,
  SHIP,
  WEAPONS,
  enemy,
  Game,
} from '../../webroot/js/mispql/iocdefender.mjs';

/** A game that sends no enemies: the level banner never ends. */
function quiet() {
  const g = new Game(lcd.makeRng(0));
  g.banner = 10 ** 6;
  return g;
}

describe('IOC Defender', () => {
  test('sprites are rectangles', () => {
    const sprites = [
      SHIP, ...ioc.ROCKS, ioc.BIG_BOOM, ioc.BOX, ioc.HEART, ioc.BOOM, ioc.SHOT, ioc.ENEMY_SHOT,
      ioc.MISSILE, ioc.BOMB, ...Object.values(ioc.ICONS), ...ioc.DIGITS,
      ...Object.values(ioc.KINDS).map((kind) => kind[0]),
      ...Object.values(BOSSES).map((boss) => boss[0]),
    ];
    for (const sprite of sprites) {
      assert.equal(new Set(sprite.map((row) => row.length)).size, 1, sprite.join('\n'));
    }
    for (const boss of Object.values(BOSSES)) {
      assert.ok(boss[0].length <= H);
    }
  });

  test('the ship stays on screen', () => {
    const g = quiet();
    for (let i = 0; i < 50; i++) {
      g.move(-1, -1);
    }
    assert.deepEqual([g.x, g.y], [0, 0]);
    for (let i = 0; i < 50; i++) {
      g.move(1, 1);
    }
    assert.deepEqual([g.x, g.y], [Math.floor(lcd.WIDTH / 2), H - SHIP.length]);
  });

  test('fire waits and keeps to a few shots', () => {
    const g = quiet();
    g.fire();
    g.fire();
    assert.equal(g.shots.length, 1);
    for (let i = 0; i < 12; i++) {
      g.fire();
      g.step();
    }
    assert.ok(g.shots.length > 1 && g.shots.length <= ioc.SHOTS);
  });

  test('a shot brings an enemy down', () => {
    const g = quiet();
    g.enemies = [enemy('bug', 20, 10, 1)];
    g.shots = [[16, 12]];
    g.step();
    assert.deepEqual([g.enemies, g.score, g.booms.length], [[], 5, 1]);
  });

  test('a hit costs a life and the ship blinks', () => {
    const g = quiet();
    g.enemies = [enemy('dropper', g.x, g.y, 1)];
    g.step();
    assert.deepEqual([g.lives, g.blink, g.score], [2, ioc.BLINK, 0]);
    g.enemies = [enemy('phish', g.x, g.y, 2)];
    g.step();
    assert.equal(g.lives, 2);
    g.enemies = [];
    g.blink = 0;
    g.lives = 1;
    g.enemyShots = [[g.x + 6, g.y + 3, -2, 0]];
    g.step();
    assert.ok(g.over);
  });

  test('every few kills leave a pick-up', () => {
    const g = quiet();
    g.kills = DROP_EVERY - 1;
    g.enemies = [enemy('bug', 20, 10, 1)];
    g.shots = [[16, 12]];
    g.step();
    assert.equal(g.pickups.length, 1);
    g.pickups = [[g.x + 2, g.y, 'laser'], [g.x + 2, g.y, 'laser'], [g.x + 2, g.y, 'heart']];
    g.step();
    assert.deepEqual(
      [g.weapon, g.stock, g.lives, g.pickups],
      ['laser', 2 * WEAPONS.laser, 4, []],
    );
  });

  test('special weapons', () => {
    const g = quiet();
    g.special();
    assert.deepEqual([g.missiles, g.beam, g.bombs], [[], 0, []]); // nothing to fire yet
    g.weapon = 'missile';
    g.stock = 1;
    g.enemies = [enemy('phish', 30, g.y, 2)];
    g.special();
    for (let i = 0; i < 6; i++) {
      g.step();
    }
    assert.deepEqual([g.stock, g.enemies, g.score], [0, [], 15]);
    g.weapon = 'laser';
    g.stock = 1;
    g.cooldown = 0;
    g.enemies = [enemy('phish', 30, g.y, 2), enemy('phish', 60, g.y, 2)];
    g.special();
    for (let i = 0; i < ioc.BEAM; i++) {
      g.step();
    }
    assert.deepEqual(g.enemies, []);
    g.weapon = 'bomb';
    g.stock = 1;
    g.cooldown = 0;
    g.enemies = [enemy('phish', g.x + 30, g.y - 4, 2), enemy('phish', g.x + 34, g.y + 6, 2)];
    g.special();
    for (let i = 0; i < ioc.FUSE; i++) {
      g.step();
    }
    assert.deepEqual(g.enemies, []);
  });

  for (const level of [1, 2, 3, 4, 5]) {
    test(`level ${level} ends with its boss`, () => {
      const g = quiet();
      g.start(level);
      g.banner = 0;
      g.waiting = 0;
      g.step();
      assert.deepEqual(g.enemies.map((e) => e.kind), [BOSS_ORDER[(level - 1) % BOSS_ORDER.length]]);
      let fired = 0;
      for (let i = 0; i < 300; i++) {
        g.blink = 99; // untouchable: only the boss's moves are tested
        g.step();
        fired = Math.max(fired, g.enemyShots.length);
      }
      assert.ok(fired);
      assert.ok(g.enemies[0].x < lcd.WIDTH);
      g.enemies[0].hp = 1;
      g.missiles = [[g.enemies[0].x - 4, g.enemies[0].y + 2]];
      g.step();
      assert.equal(g.level, level + 1);
      assert.equal(g.notice, `Level ${level + 1}`);
      assert.equal(g.pickups[0][2], 'heart');
    });
  }

  test('the bosses come in the documented order', () => {
    assert.deepEqual(BOSS_ORDER, ['botnet', 'worm', 'ransomware', 'apt']);
  });

  function ground(g) {
    const screen = new lcd.Screen(g.height);
    g.drawGround(screen);
    const set = new Set();
    for (let y = 0; y < g.height; y++) {
      for (let x = 0; x < lcd.WIDTH; x++) {
        if (screen.on(x, y)) {
          set.add(x + ',' + y);
        }
      }
    }
    return [...set].map((s) => s.split(',').map(Number));
  }

  test('the ground scrolls and does no harm', () => {
    const g = quiet();
    g.y = H - SHIP.length; // down among the hills
    const before = ground(g);
    assert.ok(before.length);
    assert.ok(Math.min(...before.map((p) => p[1])) >= ioc.TOP + H - 15);
    g.step();
    g.step(); // one pixel
    const after = ground(g);
    const key = (p) => p[0] + ',' + p[1];
    const kept = after.filter((p) => p[0] < lcd.WIDTH - 1).map(key).sort();
    const shifted = before.filter((p) => p[0] > 0).map((p) => key([p[0] - 1, p[1]])).sort();
    assert.deepEqual(kept, shifted);
    for (let i = 0; i < 1000; i++) {
      g.step();
    }
    assert.equal(g.lives, ioc.LIVES);
    assert.ok(g.ridge.length < 400);
  });

  test('the status bar is pixels', () => {
    const g = new Game(lcd.makeRng(0));
    g.weapon = 'bomb';
    g.stock = 7;
    g.score = 120;
    assert.equal(g.height, ioc.TOP + H);
    assert.equal(g.notice, 'Level 1');
    const screen = new lcd.Screen(g.height);
    g.draw(screen);
    const row = (y) => Array.from({ length: lcd.WIDTH }, (_, x) => screen.on(x, y));
    // hearts and digits fill the bar's rows, the row under it stays clear
    assert.ok(row(0).some(Boolean) || row(1).some(Boolean));
    assert.ok(!row(ioc.TOP - 1).some(Boolean));
    // the score "00120" is drawn right-aligned: the digit 1 sits at its third place
    const x = lcd.WIDTH - 20 + 4 * 2;
    ioc.DIGITS[1].forEach((line, dy) => {
      line.split('').forEach((ch, dx) => {
        assert.equal(screen.on(x + dx, dy), ch === '#');
      });
    });
  });
});
