import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// 빌드 결과는 로비(portal)가 내주도록 백엔드의 static 폴더에 둔다.
const backend = 'http://localhost:8080'
export default defineConfig({
  plugins: [vue()],
  build: { outDir: '../backend/src/main/resources/static', emptyOutDir: true },
  server: {
    proxy: Object.fromEntries(['/login', '/export-login', '/logout', '/api', '/config', '/demo'].map((p) => [p, backend])),
  },
})
