/**
 * "Explain" buttons: open the plain-language help for a setting in one
 * shared native <dialog>. Content comes from <template> elements printed by
 * ADC_Security_Help::render_templates(). Esc, the close buttons and a click
 * on the backdrop close it; the browser returns focus to the button.
 */
(function () {
    var dialog = document.getElementById('adc-help-dialog');
    if (!dialog || typeof dialog.showModal !== 'function') {
        return;
    }

    var title = dialog.querySelector('.adc-help-title');
    var body = dialog.querySelector('.adc-help-body');

    document.documentElement.classList.add('adc-help-ready');

    function open(topic) {
        var template = document.getElementById('adc-help-topic-' + topic);
        if (!template) {
            return;
        }

        title.textContent = template.getAttribute('data-title');
        body.replaceChildren(template.content.cloneNode(true));
        body.scrollTop = 0;
        dialog.showModal();
    }

    document.addEventListener('click', function (event) {
        var trigger = event.target.closest('[data-adc-help]');
        if (trigger) {
            event.preventDefault();
            open(trigger.getAttribute('data-adc-help'));
            return;
        }

        if (!dialog.open) {
            return;
        }

        // A click on the backdrop lands on the <dialog> element itself.
        if (event.target === dialog || event.target.closest('[data-adc-help-close]')) {
            dialog.close();
        }
    });
})();
