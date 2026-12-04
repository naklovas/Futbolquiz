// Shared vanilla JS used across the app: delete-confirmation modal + client-side table search.

function openConfirmModal(formId, message) {
    var modal = document.getElementById('confirm-modal');
    var msgEl = document.getElementById('confirm-modal-message');
    var confirmBtn = document.getElementById('confirm-modal-confirm');
    if (!modal || !msgEl || !confirmBtn) return;

    msgEl.textContent = message;
    confirmBtn.onclick = function () {
        var form = document.getElementById(formId);
        if (form) form.submit();
    };
    modal.classList.remove('hidden');
}

function closeConfirmModal() {
    var modal = document.getElementById('confirm-modal');
    if (modal) modal.classList.add('hidden');
}

function showLoadingOverlay() {
    var overlay = document.getElementById('loading-overlay');
    if (overlay) overlay.classList.remove('hidden');
}

function hideLoadingOverlay() {
    var overlay = document.getElementById('loading-overlay');
    if (overlay) overlay.classList.add('hidden');
}

// Turns a Branch <select> into a combobox of branch names scoped to the
// currently selected Country. `locations` is an array of { CountryId, Branch }
// for every active Location. Re-filters whenever the #CountryId select/hidden
// input changes (and works unchanged for non-admins, whose country never
// changes). `currentValue` is the value the field was bound to on page load
// (Model.Branch) -- if it isn't in the filtered Locations list (legacy
// free-text data, or a value for a different country), it's kept as an extra
// selected option instead of being silently dropped.
function initBranchCombobox(selectId, locations, currentValue) {
    var select = document.getElementById(selectId);
    if (!select) return;
    var usedInitialValue = false;

    function refresh() {
        var countryField = document.getElementById('CountryId');
        var countryId = countryField ? parseInt(countryField.value, 10) : NaN;
        var value = usedInitialValue ? select.value : (currentValue || '');
        usedInitialValue = true;

        select.innerHTML = '';
        var placeholder = document.createElement('option');
        placeholder.value = '';
        placeholder.textContent = '-- Select --';
        select.appendChild(placeholder);

        var seen = {};
        var matched = false;
        (locations || []).forEach(function (loc) {
            if (!isNaN(countryId) && loc.CountryId !== countryId) return;
            if (seen[loc.Branch]) return;
            seen[loc.Branch] = true;
            var opt = document.createElement('option');
            opt.value = loc.Branch;
            opt.textContent = loc.Branch;
            if (loc.Branch === value) { opt.selected = true; matched = true; }
            select.appendChild(opt);
        });

        if (value && !matched) {
            var extra = document.createElement('option');
            extra.value = value;
            extra.textContent = value;
            extra.selected = true;
            select.insertBefore(extra, select.children[1] || null);
        }
    }

    var countryField = document.getElementById('CountryId');
    if (countryField) countryField.addEventListener('change', refresh);
    refresh();
}

function initLocationCategoryToggle(categorySelectId, branchSelectId, evmBranchValue) {
    var categoryField = document.getElementById(categorySelectId);
    var branchSelect = document.getElementById(branchSelectId);
    if (!categoryField || !branchSelect) return;

    var hiddenBranch = document.createElement('input');
    hiddenBranch.type = 'hidden';
    hiddenBranch.name = branchSelect.name;
    hiddenBranch.disabled = true;
    branchSelect.insertAdjacentElement('afterend', hiddenBranch);

    function forceBranchOption(value) {
        var found = false;
        for (var i = 0; i < branchSelect.options.length; i++) {
            if (branchSelect.options[i].value === value) {
                branchSelect.options[i].selected = true;
                found = true;
                break;
            }
        }
        if (!found && value) {
            var opt = document.createElement('option');
            opt.value = value;
            opt.textContent = value;
            opt.selected = true;
            branchSelect.insertBefore(opt, branchSelect.children[1] || null);
        }
    }

    function refresh() {
        var category = categoryField.value;
        if (category === 'Turkiye') {
            forceBranchOption(evmBranchValue);
            branchSelect.disabled = true;
            hiddenBranch.value = evmBranchValue;
            hiddenBranch.disabled = false;
        } else if (category === 'Cloud') {
            branchSelect.value = '';
            branchSelect.disabled = true;
            hiddenBranch.value = '';
            hiddenBranch.disabled = false;
        } else {
            branchSelect.disabled = false;
            hiddenBranch.disabled = true;
        }
    }

    categoryField.addEventListener('change', refresh);
    refresh();
}

// Repeater for a device's additional IP addresses. `rows` is the list the
// record arrived with ({ Id, IpAddress, Label, SourceZiraatYdId }), `labels`
// a handful of suggestions for the description box.
//
// Why a repeater and not a textarea of addresses: each address carries its own
// description ("inside", "HA"), and the ones that came from the device pool
// carry the scan row they came from, which has to survive a save so the pool
// stops listing them as "not added".
//
// The description is free text with suggestions, not a fixed list: an address
// means different things in different countries' networks, and a closed list
// would fill up with "Other" within a month.
function initDeviceIpRepeater(listId, templateId, addBtnId, rows, labels) {
    var list = document.getElementById(listId);
    var template = document.getElementById(templateId);
    var addBtn = document.getElementById(addBtnId);
    if (!list || !template || !addBtn) return;

    var suggestions = labels || [];

    function reindex() {
        var all = list.querySelectorAll('.device-ip-row');
        all.forEach(function (row, i) {
            row.querySelector('.device-ip-id').name = 'AdditionalIpAddresses[' + i + '].Id';
            row.querySelector('.device-ip-address').name = 'AdditionalIpAddresses[' + i + '].IpAddress';
            row.querySelector('.device-ip-label').name = 'AdditionalIpAddresses[' + i + '].Label';
            row.querySelector('.device-ip-source').name = 'AdditionalIpAddresses[' + i + '].SourceZiraatYdId';
        });
    }

    function wireSuggestions(row) {
        var input = row.querySelector('.device-ip-label');
        var panel = row.querySelector('.device-ip-label-options');
        if (!input || !panel || suggestions.length === 0) return;

        function render() {
            var typed = input.value.toLowerCase();
            var matches = suggestions.filter(function (s) {
                return typed === '' || s.toLowerCase().indexOf(typed) !== -1;
            });
            panel.innerHTML = '';
            if (matches.length === 0) { panel.classList.add('hidden'); return; }
            matches.forEach(function (s) {
                var item = document.createElement('div');
                item.className = 'px-3 py-2 text-sm text-slate-700 hover:bg-slate-100 cursor-pointer';
                item.textContent = s;
                // mousedown, not click: blur fires first on click and would
                // close the panel before the selection is read.
                item.addEventListener('mousedown', function (e) {
                    e.preventDefault();
                    input.value = s;
                    panel.classList.add('hidden');
                });
                panel.appendChild(item);
            });
            panel.classList.remove('hidden');
        }

        input.addEventListener('focus', render);
        input.addEventListener('input', render);
        input.addEventListener('blur', function () {
            setTimeout(function () { panel.classList.add('hidden'); }, 100);
        });
    }

    function addRow(data) {
        var node = template.content.cloneNode(true);
        var row = node.querySelector('.device-ip-row');
        if (data) {
            row.querySelector('.device-ip-id').value = data.Id || 0;
            row.querySelector('.device-ip-address').value = data.IpAddress || '';
            row.querySelector('.device-ip-label').value = data.Label || '';
            row.querySelector('.device-ip-source').value = data.SourceZiraatYdId == null ? '' : data.SourceZiraatYdId;
        }
        row.querySelector('.remove-device-ip-btn').addEventListener('click', function () {
            row.remove();
            reindex();
        });
        wireSuggestions(row);
        list.appendChild(row);
    }

    // No empty starter row here, unlike the contacts repeater: most devices
    // have one address, and an empty row invites a half-filled one.
    (rows || []).forEach(addRow);
    reindex();

    addBtn.addEventListener('click', function () {
        addRow(null);
        reindex();
        var son = list.querySelector('.device-ip-row:last-child .device-ip-address');
        if (son) son.focus();
    });
}

// Fills the Device Profile <select> with the profiles belonging to the
// currently selected Category. `profiles` is an array of
// { Id, CategoryId, Label } for every catalogue profile that has a category.
//
// The profile is a narrower statement than the category -- "Video Conference
// System" under Audio/Video -- so it only means anything inside one category.
// Changing the category therefore rebuilds the list and drops a selection that
// no longer belongs; the server rejects a mismatched pair as well, this is only
// the half the user can see.
//
// Keeps the value the record arrived with, including a profile that came from
// the device pool, as long as it still fits the selected category.
function initDeviceProfileFilter(categorySelectId, profileSelectId, profiles, currentValue) {
    var categoryField = document.getElementById(categorySelectId);
    var profileSelect = document.getElementById(profileSelectId);
    if (!categoryField || !profileSelect) return;

    var list = profiles || [];
    var chosen = currentValue ? String(currentValue) : '';

    function rebuild() {
        var categoryId = categoryField.value;
        // Secim kullanicinin en son yaptigi secimdir; ilk acilista kayitla gelen deger.
        if (profileSelect.value) chosen = profileSelect.value;

        while (profileSelect.options.length > 1) profileSelect.remove(1);

        var stillValid = false;
        list.filter(function (p) { return String(p.CategoryId) === String(categoryId); })
            .forEach(function (p) {
                var opt = document.createElement('option');
                opt.value = String(p.Id);
                opt.textContent = p.Label;
                if (String(p.Id) === chosen) { opt.selected = true; stillValid = true; }
                profileSelect.appendChild(opt);
            });

        if (!stillValid) profileSelect.value = '';
    }

    categoryField.addEventListener('change', rebuild);
    rebuild();
}

// Lightweight custom combobox for a handful of static suggestions (e.g. Location "Class").
// A plain HTML5 <input list="..."> + <datalist> looks similar but its native suggestion
// popup is unreliable about reopening once the field already holds a value that matches an
// option -- behavior varies by browser, and on some it takes clearing the field and refocusing
// to see the list again. This version manages the dropdown itself: clicking/focusing the
// field always shows the full list (not filtered by whatever it already contains), typing
// narrows it down, and picking an option always sets the value and closes the list. Requires
// a wrapper markup of <div class="relative"><input id="X">...<div id="X-options">.
function initSimpleCombobox(inputId, options) {
    var input = document.getElementById(inputId);
    var panel = document.getElementById(inputId + '-options');
    if (!input || !panel) return;

    function renderOptions(filter) {
        panel.innerHTML = '';
        var lower = (filter || '').toLowerCase();
        var matches = options.filter(function (o) { return o.toLowerCase().indexOf(lower) !== -1; });
        if (matches.length === 0) { panel.classList.add('hidden'); return; }

        matches.forEach(function (opt) {
            var item = document.createElement('div');
            item.className = 'px-3 py-2 text-sm text-slate-700 hover:bg-brand-50 cursor-pointer';
            item.textContent = opt;
            item.addEventListener('mousedown', function (e) {
                e.preventDefault();
                input.value = opt;
                panel.classList.add('hidden');
            });
            panel.appendChild(item);
        });
        panel.classList.remove('hidden');
    }

    input.addEventListener('focus', function () {
        renderOptions('');
        input.select();
    });
    input.addEventListener('click', function () { renderOptions(''); });
    input.addEventListener('input', function () { renderOptions(input.value); });

    document.addEventListener('click', function (e) {
        if (e.target !== input && !panel.contains(e.target)) {
            panel.classList.add('hidden');
        }
    });
}

function filterRows(inputEl, tableId) {
    var filter = inputEl.value.toLowerCase();
    var rows = document.querySelectorAll('#' + tableId + ' tbody tr');
    rows.forEach(function (row) {
        var text = row.textContent.toLowerCase();
        row.style.display = text.indexOf(filter) !== -1 ? '' : 'none';
    });
}

// Column chooser: any <table id="..." data-colchooser="storage-key"> gets a
// "Columns" show/hide dropdown, wired to a button/panel with matching IDs
// (col-chooser-btn-<tableId> / col-chooser-panel-<tableId>). Column headers
// need data-col="<key>" on both the <th> and its matching <td>s; cells
// without data-col (e.g. the actions column) are always shown. A header can
// add data-default-hidden="true" for extra/detail columns that should start
// hidden the very first time a user opens this table (before they've saved
// any preference of their own). Choice is remembered per table via
// localStorage.
function initColumnChooser(table) {
    var storageKey = table.getAttribute('data-colchooser');
    var btn = document.getElementById('col-chooser-btn-' + table.id);
    var panel = document.getElementById('col-chooser-panel-' + table.id);
    var headerCells = table.querySelectorAll('thead th[data-col]');
    if (!storageKey || !btn || !panel || headerCells.length === 0) return;

    var saved = localStorage.getItem(storageKey);
    var hidden = [];
    if (saved === null) {
        headerCells.forEach(function (th) {
            if (th.getAttribute('data-default-hidden') === 'true') hidden.push(th.getAttribute('data-col'));
        });
    } else {
        try { hidden = JSON.parse(saved); } catch (e) { hidden = []; }
    }

    function applyVisibility() {
        headerCells.forEach(function (th) {
            var col = th.getAttribute('data-col');
            var isHidden = hidden.indexOf(col) !== -1;
            table.querySelectorAll('[data-col="' + col + '"]').forEach(function (cell) {
                cell.classList.toggle('hidden', isHidden);
            });
        });
    }

    panel.innerHTML = '';
    headerCells.forEach(function (th) {
        var col = th.getAttribute('data-col');
        var label = document.createElement('label');
        label.className = 'flex items-center gap-2 px-3 py-1.5 text-sm text-slate-700 hover:bg-slate-50 cursor-pointer';

        var checkbox = document.createElement('input');
        checkbox.type = 'checkbox';
        checkbox.checked = hidden.indexOf(col) === -1;
        checkbox.className = 'rounded border-slate-300 text-brand-600 focus:ring-brand-500';
        checkbox.addEventListener('change', function () {
            if (checkbox.checked) {
                hidden = hidden.filter(function (c) { return c !== col; });
            } else if (hidden.indexOf(col) === -1) {
                hidden.push(col);
            }
            localStorage.setItem(storageKey, JSON.stringify(hidden));
            applyVisibility();
        });

        label.appendChild(checkbox);
        label.appendChild(document.createTextNode(th.textContent.trim()));
        panel.appendChild(label);
    });

    applyVisibility();

    btn.addEventListener('click', function (e) {
        e.stopPropagation();
        panel.classList.toggle('hidden');
    });
    document.addEventListener('click', function (e) {
        if (!panel.classList.contains('hidden') && !panel.contains(e.target) && e.target !== btn) {
            panel.classList.add('hidden');
        }
    });
}

document.addEventListener('DOMContentLoaded', function () {
    var modal = document.getElementById('confirm-modal');
    if (modal) {
        modal.addEventListener('click', function (e) {
            if (e.target === modal) closeConfirmModal();
        });
    }

    document.querySelectorAll('table[data-colchooser]').forEach(initColumnChooser);
});

// If the browser restores this page from back/forward cache (bfcache) with the
// loading overlay still showing from just before navigating away, hide it.
window.addEventListener('pageshow', function (e) {
    if (e.persisted) hideLoadingOverlay();
});
