"""Native desktop interface. No browser engine, analytics or background probes."""
from __future__ import annotations

from pathlib import Path
from queue import Empty, Queue
import threading
import sys

from .core import Cancelled, Report, diagnose, normalize_host


def launch(language: str) -> int:
    from .__main__ import SUMMARIES, format_report
    try:
        import tkinter as tk
        from tkinter import ttk, filedialog, messagebox
    except ImportError:
        print('Tkinter unavailable; run CLI instead.', file=sys.stderr)
        return 2
    ru = language == 'ru'
    def tr(en: str, rus: str) -> str:
        return rus if ru else en
    try:
        root = tk.Tk()
    except tk.TclError:
        print('No graphical display available; run CLI instead.', file=sys.stderr)
        return 2

    bg, card, border, fg, muted, accent = '#101822','#1a2636','#2a394b','#eef4fb','#aebed0','#4bd9b7'
    root.title('FixMyInternet • 0.1.0')
    root.geometry('920x660'); root.minsize(720,580); root.configure(bg=bg)
    root.option_add('*Font', ('Segoe UI', 10))
    style = ttk.Style(root); style.theme_use('clam')
    style.configure('TButton', background='#27384b', foreground=fg, bordercolor=border, padding=(12,9), font=('Segoe UI',10,'bold'))
    style.map('TButton',background=[('active','#35485e'),('disabled','#202b37')],foreground=[('disabled','#677486')])
    style.configure('Accent.TButton',background=accent,foreground='#142c2b',bordercolor=accent)
    style.map('Accent.TButton',background=[('active','#7aebd0'),('disabled','#243b3c')],foreground=[('disabled','#789087')])
    style.configure('TEntry',fieldbackground='#101822',foreground=fg,insertcolor=fg,bordercolor=border,padding=6)
    style.configure('Treeview',background=card,fieldbackground=card,foreground=fg,rowheight=34,borderwidth=0,font=('Segoe UI',10))
    style.configure('Treeview.Heading',background='#223247',foreground=muted,borderwidth=0,font=('Segoe UI',9,'bold'),padding=7)
    style.map('Treeview',background=[('selected','#2b4959')],foreground=[('selected',fg)])
    style.configure('Horizontal.TProgressbar',troughcolor='#34455b',background=accent,borderwidth=0,lightcolor=accent,darkcolor=accent)

    def label(parent,text='',**kw):
        return tk.Label(parent,text=text,bg=kw.pop('bg',card),fg=kw.pop('fg',fg),anchor='w',**kw)
    def panel(parent):
        return tk.Frame(parent,bg=card,highlightbackground=border,highlightthickness=1)

    shell = tk.Frame(root,bg=bg,padx=22,pady=16); shell.pack(fill='both',expand=True)
    mast = tk.Frame(shell,bg=bg); mast.pack(fill='x', pady=(0,12))
    label(mast,'FIXMYINTERNET',bg=bg,fg=accent,font=('Segoe UI',11,'bold')).pack(anchor='w')
    label(mast,tr('Find where the connection fails','Найдите, где пропала связь'),bg=bg,font=('Segoe UI',20,'bold')).pack(anchor='w',pady=(3,2))
    label(mast,tr('Direct diagnostics • no settings changed • local report','Прямые проверки • без изменения настроек • локальный отчёт'),bg=bg,fg=muted).pack(anchor='w')

    form = panel(shell); form.pack(fill='x',pady=(0,10)); form.columnconfigure(0,weight=1); form.columnconfigure(1,weight=1)
    label(form,tr('WEBSITE TO TEST','ПРОВЕРЯЕМЫЙ САЙТ'),fg=muted,font=('Segoe UI',9,'bold')).grid(row=0,column=0,sticky='w',padx=14,pady=(10,4))
    label(form,tr('COMPARISON SITE · OPTIONAL','САЙТ СРАВНЕНИЯ · НЕОБЯЗАТЕЛЬНО'),fg=muted,font=('Segoe UI',9,'bold')).grid(row=0,column=1,sticky='w',padx=14,pady=(10,4))
    target = ttk.Entry(form); target.grid(row=1,column=0,sticky='ew',padx=14,pady=(0,6)); target.insert(0,'example.com')
    control = ttk.Entry(form); control.grid(row=1,column=1,sticky='ew',padx=14,pady=(0,6)); control.insert(0,'')
    label(form,tr('Only the entered hosts receive DNS and HTTPS probes.','DNS- и HTTPS-запросы направляются только на введённые сайты.'),fg=muted,font=('Segoe UI',9)).grid(row=2,column=0,columnspan=2,sticky='w',padx=14,pady=(0,6))
    toolbar = tk.Frame(form,bg=card); toolbar.grid(row=3,column=0,columnspan=2,sticky='ew',padx=14,pady=(0,12))

    summary = panel(shell); summary.pack(fill='x',pady=(0,10))
    status = label(summary,tr('READY','ГОТОВО'),fg=accent,font=('Segoe UI',10,'bold')); status.pack(fill='x',padx=14,pady=(11,3))
    message = label(summary,tr('Enter a website and select Diagnose.','Введите адрес сайта и нажмите «Проверить».'),fg=fg,justify='left',wraplength=790)
    message.pack(fill='x',padx=14,pady=(0,7))
    progress = ttk.Progressbar(summary,mode='indeterminate',length=100); progress.pack(fill='x',padx=14,pady=(0,11))

    body = panel(shell); body.pack(fill='both',expand=True)
    label(body,tr('EVIDENCE','РЕЗУЛЬТАТЫ ПРОВЕРОК'),fg=muted,font=('Segoe UI',9,'bold')).pack(anchor='w',padx=12,pady=10)
    tree = ttk.Treeview(body,columns=('stage','state','detail','time'),show='headings',selectmode='none',height=5)
    for key,text,width,stretch in [('stage',tr('Check','Проверка'),180,False),('state',tr('Result','Статус'),105,False),('detail',tr('Finding','Результат'),375,True),('time',tr('Time','Время'),83,False)]:
        tree.heading(key,text=text);tree.column(key,width=width,minwidth=60,stretch=stretch)
    tree.tag_configure('ok',foreground='#7fe7cc');tree.tag_configure('failed',foreground='#ff9f9f');tree.tag_configure('unknown',foreground='#f0ce84')
    scroll=ttk.Scrollbar(body,orient='vertical',command=tree.yview); tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right',fill='y',padx=(0,6),pady=(0,8));tree.pack(fill='both',expand=True,padx=(12,0),pady=(0,8))
    footer=tk.Frame(shell,bg=bg);footer.pack(fill='x',pady=(11,0))
    label(footer,tr('Report privacy: host names, IPs and credentials omitted.','В отчёте скрыты имена сайтов, IP-адреса и учётные данные.'),bg=bg,fg=muted,font=('Segoe UI',9)).pack(side='left')

    names = {'default_route':tr('Default route','Маршрут'), 'gateway':tr('Gateway (ICMP)','Шлюз (ICMP)'), 'target_dns':tr('Website DNS','DNS сайта'), 'target_https':tr('Website HTTPS','HTTPS сайта'), 'control_dns':tr('Comparison DNS','DNS сравнения'), 'control_https':tr('Comparison HTTPS','HTTPS сравнения')}
    states = {'ok':tr('OK','Успех'),'failed':tr('Failed','Ошибка'),'unknown':tr('Unknown','Неясно'),'skipped':tr('Skipped','Пропуск'),'unavailable':tr('Unavailable','Недоступно')}
    reasons = {'route_present':tr('Route found','Найден маршрут'),'no_default_route':tr('No route found','Маршрут не найден'),'route_query_unavailable':tr('Routing query incomplete','Не удалось полностью проверить маршруты'),'icmp_reply':tr('ICMP reply received','Получен ответ ICMP'),'no_icmp_reply':tr('No reply; ICMP may be blocked','Нет ответа; ICMP может блокироваться'),'no_gateway_or_ping':tr('Gateway or ping unavailable','Нет шлюза или ping'),'resolved':tr('Name resolved','Имя разрешено'),'resolver_unavailable_or_timeout':tr('Resolver unavailable or timed out','DNS недоступен или тайм-аут'),'name_not_found':tr('Name not found','Имя не найдено'),'dns_error':tr('DNS error','Ошибка DNS'),'dns_no_addresses':tr('No returned addresses','Нет адресов'),'needs_dns':tr('DNS required','Требуется DNS'),'certificate_error':tr('Certificate not verified','Сертификат не проверен'),'tls_error':tr('TLS error','Ошибка TLS'),'connect_timeout':tr('Timed out','Тайм-аут'),'connection_refused':tr('Connection refused','Соединение отклонено'),'connection_or_http_error':tr('Connection or HTTP error','Ошибка соединения или HTTP')}
    events: Queue = Queue()
    cancel_event = threading.Event()
    current: list[Report] = []
    active = False
    def show_rows(report: Report):
        for item in tree.get_children(): tree.delete(item)
        for item in report.checks:
            detail = reasons.get(item.reason,item.reason.replace('_',' ').upper() if item.reason.startswith('http_') else item.reason)
            tree.insert('', 'end',values=(names[item.name],states[item.state],detail,'—' if item.milliseconds is None else f'{item.milliseconds} ms'),tags=(item.state,))
    def finish() -> None:
        nonlocal active
        active=False; progress.stop();start_button.configure(state='normal');cancel_button.configure(state='disabled');target.configure(state='normal');control.configure(state='normal')
    def poll() -> None:
        try:
            while True:
                kind,data=events.get_nowait()
                if kind=='progress' and not cancel_event.is_set() and data!='completed':
                    message.configure(text=tr('Checking: ','Проверяем: ')+names.get(data,data))
                elif kind=='report':
                    finish()
                    if cancel_event.is_set():
                        status.configure(text=tr('CANCELLED','ОТМЕНЕНО'),fg=muted);message.configure(text=tr('No further probes were started.','Новые проверки не запускались.'));continue
                    current[:]=[data];show_rows(data)
                    status.configure(text=tr('COMPLETE','ПРОВЕРКА ЗАВЕРШЕНА'),fg=accent)
                    message.configure(text=SUMMARIES[data.diagnosis][int(ru)] + '  '+tr('Confidence: ','Уверенность: ')+({'high':tr('high','высокая'),'medium':tr('medium','средняя'),'low':tr('low','низкая')}[data.confidence]))
                    save_button.configure(state='normal');copy_button.configure(state='normal')
                elif kind in ('cancelled','error'):
                    finish();status.configure(text=tr('CANCELLED','ОТМЕНЕНО') if kind=='cancelled' else tr('ERROR','ОШИБКА'),fg=muted)
                    message.configure(text=tr('No further probes were started.','Новые проверки не запускались.') if kind=='cancelled' else tr('Diagnosis could not finish. Use the CLI or retry.','Не удалось завершить. Попробуйте ещё раз или используйте CLI.'))
        except Empty:
            pass
        if active: root.after(100,poll)
    def start() -> None:
        nonlocal active
        if active: return
        try:
            host=normalize_host(target.get());comparison=normalize_host(control.get()) if control.get().strip() else None
            if comparison==host: raise ValueError(tr('Comparison host must be different.','Сайт сравнения должен отличаться.'))
        except ValueError as exc:
            messagebox.showerror('FixMyInternet',str(exc));return
        active=True;cancel_event.clear();current.clear()
        for item in tree.get_children():tree.delete(item)
        start_button.configure(state='disabled');cancel_button.configure(state='normal');save_button.configure(state='disabled');copy_button.configure(state='disabled');target.configure(state='disabled');control.configure(state='disabled')
        status.configure(text=tr('CHECKING','ПРОВЕРЯЕМ'),fg=accent);message.configure(text=tr('Starting diagnostic…','Запускаем диагностику…'));progress.start(12)
        def worker() -> None:
            try:
                report=diagnose(host,comparison,cancelled=cancel_event.is_set,progress=lambda stage:events.put(('progress',stage)))
                events.put(('report',report))
            except Cancelled: events.put(('cancelled',None))
            except Exception: events.put(('error',None))
        threading.Thread(target=worker,daemon=True).start();root.after(100,poll)
    def cancel() -> None:
        if active:
            cancel_event.set();cancel_button.configure(state='disabled');status.configure(text=tr('CANCELLING','ОТМЕНА'),fg=muted);message.configure(text=tr('Waiting for the current bounded probe; no new stage will start.','Ждём завершения текущего ограниченного по времени запроса; новый этап не начнётся.'))
    def save() -> None:
        if not current:return
        path=filedialog.asksaveasfilename(defaultextension='.json',filetypes=[('JSON report','*.json')],initialfile='fixmyinternet-report.json')
        if not path:return
        try:Path(path).write_text(current[0].to_json()+'\n',encoding='utf-8')
        except OSError:messagebox.showerror('FixMyInternet',tr('Could not save report.','Не удалось сохранить.'))
    def copy() -> None:
        if not current:return
        root.clipboard_clear();root.clipboard_append(format_report(current[0],language));status.configure(text=tr('REPORT COPIED','ОТЧЁТ СКОПИРОВАН'),fg=accent)
    start_button=ttk.Button(toolbar,text=tr('Diagnose','Проверить'),style='Accent.TButton',command=start);start_button.pack(side='left')
    cancel_button=ttk.Button(toolbar,text=tr('Cancel','Отмена'),command=cancel,state='disabled');cancel_button.pack(side='left',padx=6)
    save_button=ttk.Button(toolbar,text=tr('Save JSON','Сохранить JSON'),command=save,state='disabled');save_button.pack(side='right')
    copy_button=ttk.Button(toolbar,text=tr('Copy report','Копировать отчёт'),command=copy,state='disabled');copy_button.pack(side='right',padx=6)
    def resize(event):
        if event.widget==root:message.configure(wraplength=max(420,event.width-82))
    root.bind('<Configure>',resize);root.protocol('WM_DELETE_WINDOW',lambda:(cancel_event.set(),root.destroy()));target.focus_set()
    root.mainloop();return 0
