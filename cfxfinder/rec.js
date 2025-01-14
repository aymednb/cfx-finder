const from = document.querySelector('form');
from.addEventListener('search-btn',() => {
    // Initialize Lucide icons
    e.preventDeFault();
 const captchaResponSe =   grecaptcha.getResponse();
 if (!captchaResponSe.length > 0){
    throw new Error('please comlete the captcha');
} 
const fd = new FormData(e.target);
const params = new URLSearchParams(fd);

fetch('http:http://httpbin.org/post',{
    method: 'post',
    body: params,
})

});