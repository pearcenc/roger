#if os(iOS)
import SwiftUI

struct ApprovalReviewControls {
    var locked = false
    var begin: @MainActor () -> Bool = { true }
}

extension EnvironmentValues {
    @Entry var approvalReviewControls = ApprovalReviewControls()
}

struct ApprovalActionButton<Label: View>: View {
    @Environment(\.approvalReviewControls) private var controls
    var role: ButtonRole? = nil
    let action: () -> Void
    @ViewBuilder let label: () -> Label

    var body: some View {
        Button(role: role) {
            guard !controls.locked, controls.begin() else { return }
            action()
        } label: {
            label()
        }
        .disabled(controls.locked)
        .allowsHitTesting(!controls.locked)
        .opacity(controls.locked ? 0.5 : 1)
        // A button enabled after the delay starts with a fresh gesture state.
        .id(controls.locked)
    }
}

extension ApprovalActionButton where Label == Text {
    init(_ title: String, role: ButtonRole? = nil, action: @escaping () -> Void) {
        self.init(role: role, action: action) { Text(title) }
    }
}

extension View {
    func approvalBar<Content: View>(status: String? = nil, @ViewBuilder content: () -> Content) -> some View {
        safeAreaInset(edge: .top, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                content()
                if let status { Text(status).font(.callout).frame(maxWidth: .infinity, alignment: .leading) }
            }
                .frame(maxWidth: .infinity, alignment: .trailing)
                .padding(.horizontal)
                .padding(.vertical, 6)
                .background(.bar)
                .overlay(alignment: .bottom) { Divider() }
        }
    }
}

struct ApprovalButtons: View {
    let busy: Bool
    let approveDisabled: Bool
    let approveLabel: LocalizedStringKey
    let approveHint: LocalizedStringKey
    let approve: () -> Void
    let deny: () -> Void

    var body: some View {
        HStack(spacing: 0) {
            Spacer(minLength: 0)
            ApprovalActionButton(action: approve) { decisionLabel(approved: true) }
                .buttonStyle(.plain)
                .accessibilityLabel(Text(approveLabel))
                .accessibilityHint(Text(approveHint))
                .disabled(busy || approveDisabled)
            Spacer(minLength: 0)
            ApprovalActionButton(role: .destructive, action: deny) { decisionLabel(approved: false) }
                .buttonStyle(.plain)
                .accessibilityLabel("Deny")
                .disabled(busy)
            Spacer(minLength: 0)
        }
    }

    private func decisionLabel(approved: Bool) -> some View {
        VStack(spacing: 2) {
            Group {
                if approved && busy {
                    ProgressView().controlSize(.large).accessibilityHidden(true)
                } else {
                    DecisionMark(approved: approved)
                }
            }
            .frame(width: 60, height: 60)
            Text(approved ? "Approve" : "Deny")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(DecisionMark.color(approved: approved))
                .lineLimit(1)
                .minimumScaleFactor(0.6)
        }
        .frame(width: 76)
        .padding(.vertical, 4)
        .contentShape(Rectangle())
    }
}

private struct DecisionMark: View {
    let approved: Bool

    static func color(approved: Bool) -> Color {
        approved ? Color(red: 34.0 / 255, green: 166.0 / 255, blue: 58.0 / 255) : .red
    }

    var body: some View {
        let color = Self.color(approved: approved)
        GeometryReader { geometry in
            let size = min(geometry.size.width, geometry.size.height)
            let scale = size / 100
            let transform = CGAffineTransform(scaleX: scale, y: scale)
            ZStack {
                Path { path in
                    path.addArc(center: CGPoint(x: 50, y: 50), radius: 38,
                        startAngle: .degrees(74), endAngle: .degrees(388), clockwise: false)
                    if approved {
                        path.move(to: CGPoint(x: 31, y: 51))
                        path.addLine(to: CGPoint(x: 43, y: 63))
                        path.addLine(to: CGPoint(x: 69, y: 37))
                    } else {
                        path.move(to: CGPoint(x: 37, y: 37))
                        path.addLine(to: CGPoint(x: 63, y: 63))
                        path.move(to: CGPoint(x: 63, y: 37))
                        path.addLine(to: CGPoint(x: 37, y: 63))
                    }
                }.applying(transform).stroke(color, style: StrokeStyle(lineWidth: 8 * scale, lineCap: .round, lineJoin: .round))
                Path { path in
                    path.move(to: CGPoint(x: 75.8, y: 63.7))
                    path.addLine(to: CGPoint(x: 75.3, y: 83.4))
                    path.addLine(to: CGPoint(x: 91.3, y: 72))
                    path.closeSubpath()
                }.applying(transform).fill(color)
            }
        }.aspectRatio(1, contentMode: .fit).accessibilityHidden(true)
    }
}
#endif
