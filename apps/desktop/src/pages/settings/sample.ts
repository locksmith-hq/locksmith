let atLogin = true;

export default {
  "plugin:settings|starts_at_login": () => atLogin,
  "plugin:settings|set_starts_at_login": ({ on }: { on: boolean }) => (atLogin = on),
};
