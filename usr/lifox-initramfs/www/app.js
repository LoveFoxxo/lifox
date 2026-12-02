'use strict';
const form = document.querySelector('#boot-form');
const result = document.querySelector('#result');
const effective = document.querySelector('#effective');

fetch('effective.conf', {cache: 'no-store'})
  .then(response => { if (!response.ok) throw new Error('unavailable'); return response.text(); })
  .then(text => { effective.textContent = text; })
  .catch(() => { effective.textContent = '生效配置仅在 initramfs 引导时提供。'; });

form.addEventListener('submit', async event => {
  event.preventDefault();
  result.className = '';
  result.textContent = '正在由 /init 执行服务端白名单校验…';
  const fields = new URLSearchParams();
  for (const [key, value] of new FormData(form).entries()) fields.append(key, value);
  try {
    const response = await fetch('cgi-bin/validate', {
      method: 'POST',
      headers: {'Content-Type': 'application/x-www-form-urlencoded'},
      body: fields.toString(),
      cache: 'no-store'
    });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    const verdict = await response.json();
    if (!verdict.ok) throw new Error(verdict.field ? `字段 ${verdict.field} 未通过` : '参数未通过');
    result.className = 'pass';
    result.textContent = '校验通过。配置未被保存；持久化仍需 lifox.persist=1。';
  } catch (error) {
    result.className = 'fail';
    result.textContent = `校验失败：${error.message}。未修改任何配置。`;
  }
});
