import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/index.ts', 'src/langchain/index.ts', 'src/langgraph/index.ts'],
  format: ['esm'],
  dts: true,
  sourcemap: true,
  clean: true,
  target: 'es2022',
})
