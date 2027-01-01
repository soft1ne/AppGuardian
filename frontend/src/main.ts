import '@quasar/extras/material-icons/material-icons.css';
import 'quasar/src/css/index.sass';
import './app.css';
import { createPinia } from 'pinia';
import { Notify, Quasar } from 'quasar';
import langFr from 'quasar/lang/fr';
import { createApp } from 'vue';
import App from './App.vue';
import { i18n } from './i18n';
import { router } from './router';

createApp(App)
  .use(createPinia())
  .use(router)
  .use(i18n)
  .use(Quasar, { plugins: { Notify }, lang: langFr, config: { brand: { primary: '#1f4e5f', secondary: '#3d7a8c', negative: '#a4262c', positive: '#2b6e44', warning: '#8a5a00' } } })
  .mount('#app');
