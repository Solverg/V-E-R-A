//! Bound the Windows host backdrop to the visible panes of the main WebView.
//! Leave the caption, hit testing, resize handles and tray lifecycle to Tauri.
use std::cell::RefCell;
use windows::{
    core::{Interface, Result},
    System::{DispatcherQueue, DispatcherQueueController},
    Win32::{
        Foundation::HWND,
        Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_HOSTBACKDROPBRUSH},
        System::WinRT::{
            Composition::ICompositorDesktopInterop, CreateDispatcherQueueController,
            DispatcherQueueOptions, DQTAT_COM_NONE, DQTYPE_THREAD_CURRENT,
        },
    },
    UI::{
        Composition::{
            CompositionBackdropBrush, CompositionRoundedRectangleGeometry, Compositor,
            ContainerVisual, Desktop::DesktopWindowTarget, SpriteVisual,
        },
        ViewManagement::UISettings,
    },
};
use windows_numerics::{Vector2, Vector3};

// Physical client pixels: x, y, width, height, corner radius.
type Bounds = [u32; 5];

fn valid(panels: &[Bounds]) -> bool {
    panels.len() <= 16
        && panels.iter().all(|&[x, y, w, h, radius]| {
            w > 0
                && h > 0
                && x.saturating_add(w) <= 131_072
                && y.saturating_add(h) <= 131_072
                && radius <= w.min(h) / 2
        })
}

struct Backdrop {
    compositor: Compositor,
    target: DesktopWindowTarget,
    root: ContainerVisual,
    brush: CompositionBackdropBrush,
    layers: Vec<(SpriteVisual, CompositionRoundedRectangleGeometry)>,
}

impl Backdrop {
    fn attach(hwnd: HWND, dispatcher: &mut Option<DispatcherQueueController>) -> Result<Self> {
        let enabled = 1i32;
        // SAFETY: the main window owns this live HWND. DWM copies the BOOL
        // during this call. Create a dispatcher only if this thread lacks one.
        unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_HOSTBACKDROPBRUSH,
                std::ptr::from_ref(&enabled).cast(),
                size_of_val(&enabled) as u32,
            )?;
            if dispatcher.is_none() && DispatcherQueue::GetForCurrentThread().is_err() {
                *dispatcher = Some(CreateDispatcherQueueController(DispatcherQueueOptions {
                    dwSize: size_of::<DispatcherQueueOptions>() as u32,
                    threadType: DQTYPE_THREAD_CURRENT,
                    apartmentType: DQTAT_COM_NONE,
                })?);
            }
        }
        let compositor = Compositor::new()?;
        let brush = compositor.CreateHostBackdropBrush()?;
        let root = compositor.CreateContainerVisual()?;
        let desktop: ICompositorDesktopInterop = compositor.cast()?;
        // SAFETY: called on the window thread. The target sits below WebView2.
        let target = unsafe { desktop.CreateDesktopWindowTarget(hwnd, false)? };
        target.SetRoot(&root)?;
        Ok(Self {
            compositor,
            target,
            root,
            brush,
            layers: Vec::new(),
        })
    }

    fn paint(&mut self, panels: &[Bounds]) -> Result<()> {
        // Reuse visuals on resize and scroll. There are no per-process layers.
        while self.layers.len() < panels.len() {
            let mask = self.compositor.CreateRoundedRectangleGeometry()?;
            let layer = self.compositor.CreateSpriteVisual()?;
            layer.SetBrush(&self.brush)?;
            layer.SetClip(&self.compositor.CreateGeometricClipWithGeometry(&mask)?)?;
            self.root.Children()?.InsertAtTop(&layer)?;
            self.layers.push((layer, mask));
        }
        for ((layer, mask), &[x, y, width, height, corner]) in self.layers.iter().zip(panels) {
            let size = Vector2 {
                X: width as f32,
                Y: height as f32,
            };
            let r = corner as f32;
            mask.SetCornerRadius(Vector2 { X: r, Y: r })?;
            mask.SetSize(size)?;
            layer.SetOffset(Vector3 {
                X: x as f32,
                Y: y as f32,
                Z: 0.0,
            })?;
            layer.SetSize(size)?;
            layer.SetIsVisible(true)?;
        }
        for (layer, _) in &self.layers[panels.len()..] {
            layer.SetIsVisible(false)?;
        }
        Ok(())
    }
}

impl Drop for Backdrop {
    fn drop(&mut self) {
        let _ = self.target.Close();
    }
}

#[derive(Default)]
struct State {
    backdrop: Option<Backdrop>,
    dispatcher: Option<DispatcherQueueController>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

pub fn sync(hwnd: HWND, panels: &[Bounds]) -> bool {
    STATE.with_borrow_mut(|state| {
        if panels.is_empty()
            || !valid(panels)
            || !UISettings::new()
                .and_then(|s| s.AdvancedEffectsEnabled())
                .unwrap_or(false)
        {
            state.backdrop = None;
            return false;
        }
        if state.backdrop.is_none() {
            state.backdrop = Backdrop::attach(hwnd, &mut state.dispatcher).ok();
        }
        if let Some(backdrop) = &mut state.backdrop {
            if backdrop.paint(panels).is_ok() {
                return true;
            }
            state.backdrop = None;
        }
        false
    })
}

pub fn shutdown() {
    STATE.with_borrow_mut(|state| {
        state.backdrop = None;
        if let Some(queue) = state.dispatcher.take() {
            let _ = queue.ShutdownQueueAsync();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_variable_layouts_and_rejects_invalid_or_excessive_surfaces() {
        assert!(valid(&[]));
        assert!(valid(&[[20, 20, 312, 935, 30], [352, 20, 1228, 111, 25]]));
        assert!(valid(&[[0, 1, 20, 1, 0]; 8]));
        assert!(!valid(&[[0, 0, 0, 10, 0]]));
        assert!(!valid(&[[u32::MAX, 0, 2, 10, 1]]));
        assert!(!valid(&[[0, 0, 16, 8, 5]]));
        assert!(!valid(&[[0, 0, 16, 8, 4]; 17]));
    }
}
