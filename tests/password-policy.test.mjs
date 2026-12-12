import { test } from "node:test";
import assert from "node:assert/strict";
import {
  requireNewPassword,
  passwordStrengthHint,
} from "../admin/password-policy.mjs";

test("ID admin forms use code points and accept simple secrets without normalization", () => {
  for (const unit of ["a", "1", "中", "😀"]) {
    for (const count of [7, 8, 20, 21]) {
      const check = () => requireNewPassword(unit.repeat(count));
      if (count === 8 || count === 20) assert.doesNotThrow(check);
      else assert.throws(check, /8–20/);
    }
  }
  for (const value of ["        ", " e\u0301中😀abc "])
    assert.doesNotThrow(() => requireNewPassword(value));
  assert.throws(() => requireNewPassword("e\u0301".repeat(11)), /8–20/);
  assert.doesNotThrow(() => requireNewPassword("é".repeat(11)));
  assert.match(passwordStrengthHint("12345678"), /单一.*符合长度即可保存/);
  assert.match(passwordStrengthHint("abcdefgh"), /单一.*符合长度即可保存/);
});
