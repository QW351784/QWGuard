use gtk4 as gtk;
use gtk::prelude::*;

const APP_ID: &str = "com.qw351784.qwguard.gtk4";

fn main() {
    let app = gtk::Application::builder().application_id(APP_ID).build();
    app.connect_activate(|app| {
        let window = gtk::ApplicationWindow::builder()
            .application(app)
            .title("QWGuard 1.2.0")
            .default_width(980)
            .default_height(680)
            .build();

        let title = gtk::Label::new(Some("QWGuard 1.2.0"));
        title.add_css_class("title-1");

        let subtitle = gtk::Label::new(Some("Rust core + GTK4 shell"));
        subtitle.add_css_class("dim-label");

        let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
        content.set_valign(gtk::Align::Center);
        content.set_halign(gtk::Align::Center);
        content.append(&title);
        content.append(&subtitle);

        window.set_child(Some(&content));
        window.present();
    });
    app.run();
}
