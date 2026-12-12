// Unicode code points, with the original input passed through unchanged.
export const newPasswordRule = "8–20 个字符，不限制字符组合";
export function requireNewPassword(value) {
  const length = [...value].length;
  if (length < 8 || length > 20) throw Error(`新密码需为 ${newPasswordRule}`);
}
export function passwordStrengthHint(value) {
  if (!value) return "强度提示：建议使用更长且不重复的内容。";
  if (/^(?:\p{N}+|\p{L}+)$/u.test(value))
    return "强度提示：单一数字或字母较易猜测，符合长度即可保存。";
  return [...value].length < 12
    ? "强度提示：内容较短，建议增加长度；符合长度即可保存。"
    : "强度提示：长度较长，仍请避免常见内容和重复使用。";
}
