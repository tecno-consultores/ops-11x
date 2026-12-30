// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-110: Offline ESLint flat config over compiled CommonJS **/dist/src/**/*.js (zero extra npm deps).

export default [
  {
    files: ["**/dist/src/**/*.js"],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "commonjs",
      globals: {
        Buffer: "readonly",
        URL: "readonly",
        AbortSignal: "readonly",
        Response: "readonly",
        fetch: "readonly",
        process: "readonly",
        console: "readonly",
        __dirname: "readonly",
        __filename: "readonly",
        require: "readonly",
        module: "readonly",
        exports: "readonly",
      },
    },
    rules: {
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-undef": "error",
      "no-unreachable": "error",
      "no-unsafe-finally": "error",
      "no-unsafe-negation": "error",
      "no-dupe-keys": "error",
      "no-duplicate-case": "error",
      "no-empty": ["error", { allowEmptyCatch: false }],
      "no-var": "error",
      "prefer-const": "error",
      eqeqeq: ["error", "always"],
      "no-control-regex": "off",
      complexity: ["error", 16],
    },
  },
];
